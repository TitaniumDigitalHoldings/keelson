//! The update agent: one Uptane check, the install into the free slot, the
//! trial of the new image, and the automatic rollback if it never reports
//! itself healthy (DECISIONS D23).

use std::fmt;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;
use std::time::Instant;

use uptane_core::{
    ApprovedImage, Client, Error, FetchError, Fetcher, MetadataFile, Outcome, RepositoryKind,
    UtcTime, Vehicle,
};

use crate::config::Config;
use crate::http::{Endpoint, HttpError};
use crate::manifest::{self, EcuKey, Report};
use crate::slots::{Slots, WriteError};
use crate::state::{self, Image, State, StateError};

/// Restarts the service that runs the installed image.
pub trait Services {
    /// Makes the service start again from `current`.
    ///
    /// # Errors
    ///
    /// Any failure to signal the running service.
    fn restart(&mut self) -> io::Result<()>;
}

/// The service's own account. Restarting sends SIGHUP, as that account, to
/// the one process whose ID the service's launcher wrote in `pid_file`: the
/// launcher, which SLM keeps running, then stops the image it runs and
/// starts the one `current` points at (DECISIONS D25). The agent never needs
/// root for this, and as that account it can signal no other account.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServiceAccount {
    /// The service's user ID (a C `int`, as QNX's `uid_t` is signed).
    pub uid: i32,
    /// The service's group ID.
    pub gid: i32,
    /// Where the launcher writes its process ID.
    pub pid_file: PathBuf,
}

impl Services for ServiceAccount {
    fn restart(&mut self) -> io::Result<()> {
        // std takes IDs as i32 on QNX, where this is the identity, and as u32
        // on other systems, where a negative ID is refused.
        let out_of_range = |_| io::Error::new(io::ErrorKind::InvalidInput, "negative account ID");
        let uid = self.uid.try_into().map_err(out_of_range)?;
        let gid = self.gid.try_into().map_err(out_of_range)?;
        // The path is an argument, never part of the command text, and the file
        // must hold one process ID: never 0 (the helper's own group), "-1" or a
        // group, whoever wrote it.
        let script = r#"pid=$(cat "$1") && case $pid in ""|0|*[!0-9]*) exit 2 ;; esac && kill -s HUP "$pid""#;
        let status = Command::new("/bin/sh")
            .args(["-c", script, "keelson-restart"])
            .arg(&self.pid_file)
            .uid(uid)
            .gid(gid)
            .status()?;
        if status.success() {
            Ok(())
        } else {
            Err(io::Error::other(format!(
                "kill as uid {} {status}",
                self.uid
            )))
        }
    }
}

/// What one call to the agent did.
#[derive(Debug)]
pub enum Event {
    /// The ECU already runs what the Director assigns it.
    UpToDate,
    /// The image passed every check, is in the free slot, and is on trial.
    Installed(String),
    /// Verification refused the update; the error names the attack.
    Refused(Error),
    /// The repositories could not be reached or the download broke off.
    Unreachable(String),
    /// The Director assigns an image that already failed its trial here.
    AlreadyFailed(String),
    /// A trial is running; nothing else happens until it ends.
    TrialRunning(String),
    /// The image on trial reported healthy and is now the installed image.
    Confirmed(String),
    /// The image on trial did not report healthy in time; the installed
    /// image runs again.
    RolledBack(String),
    /// A health report that confirms nothing, and why.
    HealthIgnored(String),
}

impl fmt::Display for Event {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::UpToDate => f.write_str("up to date"),
            Self::Installed(name) => {
                write!(f, "installed {name}, waiting for it to report healthy")
            }
            Self::Refused(error) => match error.attack() {
                Some(attack) => write!(f, "REFUSED ({attack}): {error}"),
                None => write!(f, "refused: {error}"),
            },
            Self::Unreachable(reason) => write!(f, "could not reach the repositories: {reason}"),
            Self::AlreadyFailed(name) => {
                write!(
                    f,
                    "not installing {name}: it failed its trial on this ECU before"
                )
            }
            Self::TrialRunning(name) => write!(f, "{name} is on trial; check again after it"),
            Self::Confirmed(name) => write!(f, "{name} reported healthy and is now installed"),
            Self::RolledBack(name) => write!(
                f,
                "ROLLED BACK: {name} did not report healthy in time; the installed image runs again"
            ),
            Self::HealthIgnored(reason) => write!(f, "health report ignored: {reason}"),
        }
    }
}

/// A failure of the agent itself, as opposed to a refused update.
#[derive(Debug)]
pub enum AgentError {
    /// The provisioned Root metadata or the state could not be read.
    Provisioning(String),
    /// The state could not be saved, or a slot could not be switched.
    Io(io::Error),
}

impl fmt::Display for AgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Provisioning(reason) => write!(f, "provisioning: {reason}"),
            Self::Io(error) => write!(f, "{error}"),
        }
    }
}

impl std::error::Error for AgentError {}

impl From<io::Error> for AgentError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl From<StateError> for AgentError {
    fn from(error: StateError) -> Self {
        match error {
            StateError::Io(error) => Self::Io(error),
            StateError::Malformed => Self::Provisioning(error.to_string()),
        }
    }
}

/// The update agent of one ECU.
pub struct Updater<S: Services> {
    config: Config,
    client: Client,
    state: State,
    slots: Slots,
    director: Endpoint,
    image: Endpoint,
    services: S,
    /// When the running trial ends, on the monotonic clock. Set by the first
    /// tick after the switch, so download time never counts against the
    /// image, and set afresh after a restart, at most `MAX_TRIAL_WINDOWS`
    /// times for one trial.
    trial_ends: Option<Instant>,
    /// Set when opening the agent had to move `current`: the service may
    /// already have started from the old link, so the first tick restarts it.
    restart_pending: bool,
    /// Signs the version manifests (DECISIONS D30).
    ecu_key: EcuKey,
    /// What became of the last version manifest, for the status.
    manifest_note: String,
}

/// How many trial windows one image gets before it is rolled back, however
/// often the agent or the vehicle restarts during them.
const MAX_TRIAL_WINDOWS: u32 = 3;

impl<S: Services> Updater<S> {
    /// Opens the agent: the state the factory or the last run left, the
    /// provisioned Root files, the verified metadata saved by the last run
    /// checked against them (DECISIONS D26), and `current` brought into line
    /// with the state.
    ///
    /// # Errors
    ///
    /// [`AgentError::Provisioning`] if a file is missing or invalid.
    pub fn open(config: Config, services: S) -> Result<Self, AgentError> {
        let state = State::load(&config.state_dir.join("state.json"))?;
        let mut vehicle = Vehicle::new(&config.vehicle);
        let installed = state.installed.as_ref().map(Image::to_installed);
        vehicle.add_ecu(config.ecu.clone(), config.hardware_id.clone(), installed);
        let patterns: Vec<&str> = config.image_patterns.iter().map(String::as_str).collect();
        vehicle.allow_images(&config.ecu, &patterns);

        let read = |path: &PathBuf| {
            std::fs::read(path)
                .map_err(|e| AgentError::Provisioning(format!("{}: {e}", path.display())))
        };
        let director_root = read(&config.director_root)?;
        let image_root = read(&config.image_root)?;
        let saved =
            state::load_trusted(&config.state_dir.join("trusted.json"))?.unwrap_or_default();
        let client = Client::restore(&director_root, &image_root, &saved, vehicle)
            .map_err(|e| AgentError::Provisioning(e.to_string()))?;
        let ecu_key =
            EcuKey::load(&config.ecu_key).map_err(|e| AgentError::Provisioning(e.to_string()))?;
        let endpoint = |url: &str| {
            Endpoint::parse(url, config.timeout)
                .map_err(|e| AgentError::Provisioning(e.to_string()))
        };
        let mut updater = Self {
            director: endpoint(&config.director_url)?,
            image: endpoint(&config.image_url)?,
            slots: Slots::new(&config.state_dir),
            client,
            state,
            config,
            services,
            trial_ends: None,
            restart_pending: false,
            ecu_key,
            manifest_note: "none sent yet".to_owned(),
        };
        updater.restart_pending = updater.align_link()?;
        Ok(updater)
    }

    /// The agent's persisted state.
    pub fn state(&self) -> &State {
        &self.state
    }

    /// Runs one update check at system time `system_now` (Unix seconds).
    ///
    /// # Errors
    ///
    /// [`AgentError`] only for local failures; refusals are [`Event`]s.
    pub fn check(&mut self, system_now: i64) -> Result<Event, AgentError> {
        let now = self.trusted_now(system_now);
        if let Some(trial) = &self.state.trial {
            return Ok(Event::TrialRunning(trial.filename.clone()));
        }
        let mut fetcher = Repositories {
            director: &self.director,
            image: &self.image,
        };
        let event = match self
            .client
            .update(&mut fetcher, UtcTime::from_unix_seconds(now))
        {
            Ok(Outcome::UpToDate) => Event::UpToDate,
            Ok(Outcome::Install(images)) => match images.first() {
                Some(image) => self.install(image)?,
                None => Event::UpToDate,
            },
            Err(Error::Fetch { file, reason }) => Event::Unreachable(format!("{file}: {reason}")),
            Err(error) => Event::Refused(error),
        };
        // The trial is saved before `current` switches: after a crash in
        // between, the next start completes the switch (`align_link`).
        self.record(&event)?;
        if matches!(event, Event::Installed(_)) {
            self.slots.activate(self.state.active)?;
            self.restart_service()?;
        }
        self.send_manifest(&event);
        Ok(event)
    }

    /// Takes a health report from the service, which names the slot it was
    /// started from. Only the image on trial, running from its own slot, can
    /// confirm itself; a report from the previous image confirms nothing.
    ///
    /// # Errors
    ///
    /// [`AgentError::Io`] if the state cannot be saved or the link read.
    pub fn healthy(&mut self, slot: &str) -> Result<Event, AgentError> {
        let Some(trial) = self.state.trial.clone() else {
            return Ok(Event::HealthIgnored("no image is on trial".to_owned()));
        };
        let active = self.state.active;
        if slot != active.file_name() || self.slots.linked()? != Some(active) {
            return Ok(Event::HealthIgnored(format!(
                "the report came from {}, but {} is on trial in {}",
                printable(slot),
                trial.filename,
                active.file_name()
            )));
        }
        let event = match self
            .client
            .record_installed_image(&self.config.ecu, trial.to_installed())
        {
            Ok(()) => {
                self.state.trial = None;
                self.state.installed = Some(trial.clone());
                self.state.trial_windows = 0;
                self.trial_ends = None;
                Event::Confirmed(trial.filename)
            }
            Err(error) => Event::Refused(error),
        };
        self.record(&event)?;
        Ok(event)
    }

    /// Call about once a second with the monotonic time. It points `current`
    /// back where the state says if they differ, starts the window of a new
    /// trial, and ends a trial whose window has passed, or that has had
    /// `MAX_TRIAL_WINDOWS` windows, by switching back to the installed image.
    ///
    /// # Errors
    ///
    /// [`AgentError::Io`] if the state or the link cannot be written; the
    /// next tick tries again.
    pub fn tick(&mut self, now: Instant) -> Result<Option<Event>, AgentError> {
        let moved = self.align_link()?;
        if moved || std::mem::take(&mut self.restart_pending) {
            self.restart_service()?;
        }
        if self.state.trial.is_none() {
            self.trial_ends = None;
            return Ok(None);
        }
        match self.trial_ends {
            None if self.state.trial_windows < MAX_TRIAL_WINDOWS => {
                // Counted before it starts, so a restart cannot skip it.
                let mut next = self.state.clone();
                next.trial_windows = next.trial_windows.saturating_add(1);
                self.save_state(&next)?;
                self.state = next;
                self.trial_ends = now.checked_add(self.config.trial);
                Ok(None)
            }
            Some(end) if now < end => Ok(None),
            _ => self.roll_back().map(Some),
        }
    }

    /// A plain-text status for people and tools. Every value that came from
    /// outside is shown with control characters replaced, so it cannot add
    /// lines of its own.
    pub fn status(&self) -> String {
        let installed = self.state.installed.as_ref().map_or_else(
            || "nothing".to_owned(),
            |image| {
                format!(
                    "{} (release {})",
                    printable(&image.filename),
                    image.release_counter
                )
            },
        );
        let trial = self.state.trial.as_ref().map_or_else(String::new, |trial| {
            format!("on trial: {}\n", printable(&trial.filename))
        });
        format!(
            "vehicle: {}\necu: {} ({})\ninstalled: {installed}\nslot: {}\n{trial}last: {}\nmanifest: {}\n",
            self.config.vehicle,
            self.config.ecu,
            self.config.hardware_id,
            self.state.active,
            self.state.last_event,
            self.manifest_note
        )
    }

    /// Signs the vehicle version manifest and sends it to the Director: the
    /// image the ECU runs and the attack this check refused, if any (Uptane
    /// 5.4.2.1, DECISIONS D30). The counter is saved before the manifest
    /// leaves, so no two manifests share one. Nothing here can fail the
    /// check, which has already been recorded: a manifest that cannot be
    /// saved, built or sent is noted in the status, and the next check sends
    /// a newer one.
    fn send_manifest(&mut self, event: &Event) {
        let Some(installed) = self.state.installed.clone() else {
            "not sent: no image is installed yet".clone_into(&mut self.manifest_note);
            return;
        };
        let attacks_detected = match event {
            Event::Refused(error) if error.attack().is_some() => printable(&error.to_string()),
            _ => String::new(),
        };
        self.state.report_counter = self.state.report_counter.saturating_add(1);
        let counter = self.state.report_counter;
        if let Err(error) = self.save_state(&self.state) {
            self.manifest_note =
                format!("report {counter} not sent: its counter was not saved: {error}");
            return;
        }
        let report = Report {
            ecu: &self.config.ecu,
            installed: &installed,
            attacks_detected: &attacks_detected,
            counter,
            trusted_time: UtcTime::from_unix_seconds(self.state.trusted_time),
        };
        self.manifest_note =
            match manifest::vehicle_manifest(&self.ecu_key, &self.config.vehicle, &report) {
                Ok(bytes) => match self.director.put("manifest", &bytes) {
                    Ok(()) => format!("report {counter} sent to the Director"),
                    Err(error) => format!("report {counter} not sent: {error}"),
                },
                Err(error) => format!("report {counter} not built: {error}"),
            };
    }

    /// Downloads an approved image into the free slot and puts it on trial.
    fn install(&mut self, approved: &ApprovedImage) -> Result<Event, AgentError> {
        let image = Image::approved(approved);
        if self.state.failed.contains(&image.digest()) {
            return Ok(Event::AlreadyFailed(image.filename));
        }
        let free = self.state.active.other();
        let limit = approved.length().saturating_add(1);
        let mut download = match self
            .image
            .get(&format!("targets/{}", image.filename), limit)
        {
            Ok(body) => body,
            Err(error) => return Ok(Event::Unreachable(format!("{}: {error}", image.filename))),
        };
        match self.slots.write(free, &mut download, approved.verifier()) {
            Ok(()) => {}
            // Fewer bytes than signed: the download broke off, not an attack.
            Err(WriteError::Refused(Error::ImageLength {
                expected, received, ..
            })) if received < expected => {
                return Ok(Event::Unreachable(format!(
                    "{}: the download ended after {received} of {expected} bytes",
                    image.filename
                )))
            }
            Err(WriteError::Refused(error)) => return Ok(Event::Refused(error)),
            Err(WriteError::Io(error)) => {
                return Ok(Event::Unreachable(format!("{}: {error}", image.filename)))
            }
        }
        let name = image.filename.clone();
        self.state.active = free;
        self.state.trial = Some(image);
        self.state.trial_windows = 0;
        self.trial_ends = None;
        Ok(Event::Installed(name))
    }

    /// Ends the trial: saves the state with the installed image's slot as
    /// active and the trial image remembered as failed, then switches
    /// `current` back and restarts the service.
    fn roll_back(&mut self) -> Result<Event, AgentError> {
        let mut next = self.state.clone();
        let Some(trial) = next.trial.take() else {
            return Ok(Event::HealthIgnored("no image is on trial".to_owned()));
        };
        let event = Event::RolledBack(trial.filename.clone());
        next.failed.push(trial.digest());
        next.active = next.active.other();
        next.trial_windows = 0;
        next.last_event = printable(&event.to_string());
        self.save_state(&next)?;
        self.state = next;
        self.trial_ends = None;
        self.slots.activate(self.state.active)?;
        self.restart_service()?;
        Ok(event)
    }

    /// Points `current` at the slot the state names, if it points elsewhere.
    /// The state is saved before every switch, so it is the one to follow.
    /// Returns whether the link changed.
    fn align_link(&self) -> Result<bool, AgentError> {
        let linked = match self.slots.linked() {
            Ok(linked) => linked,
            Err(error) if error.kind() == io::ErrorKind::NotFound => None,
            Err(error) => return Err(error.into()),
        };
        if linked == Some(self.state.active) {
            return Ok(false);
        }
        self.slots.activate(self.state.active)?;
        Ok(true)
    }

    /// The time to check against: the system clock, but never earlier than
    /// a time already trusted, so a clock set back cannot revive expired
    /// metadata (DECISIONS D6).
    fn trusted_now(&mut self, system_now: i64) -> i64 {
        self.state.trusted_time = self.state.trusted_time.max(system_now);
        self.state.trusted_time
    }

    fn record(&mut self, event: &Event) -> Result<(), AgentError> {
        self.state.last_event = printable(&event.to_string());
        self.save_state(&self.state)
    }

    /// Saves `state` and the client's verified metadata.
    fn save_state(&self, state: &State) -> Result<(), AgentError> {
        let dir = &self.config.state_dir;
        state::save_trusted(&dir.join("trusted.json"), &self.client.saved_state())?;
        Ok(state.save(&dir.join("state.json"))?)
    }

    /// Restarts the service so it runs what `current` points at. A failure
    /// is noted but not fatal: if the new image never runs, it never reports
    /// healthy from its slot, and its trial ends with a rollback.
    fn restart_service(&mut self) -> Result<(), AgentError> {
        if let Err(error) = self.services.restart() {
            self.state.last_event = format!("{}; restart failed: {error}", self.state.last_event);
            self.save_state(&self.state)?;
        }
        Ok(())
    }
}

/// The most characters of one value from outside that the status, the state
/// and the version manifest keep.
const MAX_SHOWN: usize = 300;

/// `text` with everything but printable ASCII replaced by `?` (no control
/// characters, line separators or direction overrides from outside), cut to
/// `MAX_SHOWN` characters so that a long value cannot bloat the status, the
/// state or the manifest.
fn printable(text: &str) -> String {
    let mut shown: String = text
        .chars()
        .take(MAX_SHOWN)
        .map(|c| {
            if c == ' ' || c.is_ascii_graphic() {
                c
            } else {
                '?'
            }
        })
        .collect();
    if text.chars().nth(MAX_SHOWN).is_some() {
        shown.push_str("...");
    }
    shown
}

/// The two repositories over HTTP, as the core's [`Fetcher`].
struct Repositories<'a> {
    director: &'a Endpoint,
    image: &'a Endpoint,
}

impl Fetcher for Repositories<'_> {
    fn fetch(
        &mut self,
        repository: RepositoryKind,
        file: &MetadataFile,
        max_bytes: usize,
    ) -> Result<Vec<u8>, FetchError> {
        let endpoint = match repository {
            RepositoryKind::Director => self.director,
            RepositoryKind::Image => self.image,
        };
        // One byte over the limit lets the core see, and name, an endless data attack.
        let limit = u64::try_from(max_bytes)
            .unwrap_or(u64::MAX)
            .saturating_add(1);
        match endpoint
            .get(&file.file_name(), limit)
            .and_then(|body| body.into_bytes())
        {
            Ok(bytes) => Ok(bytes),
            Err(HttpError::NotFound) => Err(FetchError::NotFound),
            Err(error) => Err(FetchError::Failed(error.to_string())),
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;
    use std::os::unix::fs::MetadataExt;
    use std::os::unix::process::ExitStatusExt;
    use std::process::Command;

    use super::{printable, ServiceAccount, Services};
    use crate::testing::TempDir;

    /// The account that owns a file this test creates, which the restart
    /// helper may always change to.
    fn own_account(dir: &TempDir) -> ServiceAccount {
        let pid_file = dir.path().join("launcher.pid");
        fs::write(&pid_file, "").unwrap();
        let owner = fs::metadata(&pid_file).unwrap();
        ServiceAccount {
            uid: owner.uid().try_into().unwrap(),
            gid: owner.gid().try_into().unwrap(),
            pid_file,
        }
    }

    #[test]
    fn refuses_a_pid_file_that_does_not_name_one_process() {
        let dir = TempDir::new("restart-refused");
        let mut account = own_account(&dir);
        let injected = dir.path().join("injected");
        let attempt = format!("$(touch {})", injected.display());
        for content in ["", "0", "-99999", "99999 1", "1a", attempt.as_str()] {
            fs::write(&account.pid_file, content).unwrap();
            let error = account.restart().unwrap_err();
            assert!(
                error.to_string().ends_with("exit status: 2"),
                "{content:?}: {error}"
            );
        }
        assert!(!injected.exists(), "the file's text was run as a command");
    }

    #[test]
    fn sends_sighup_to_the_process_the_pid_file_names() {
        let dir = TempDir::new("restart-sent");
        let mut account = own_account(&dir);
        let mut launcher = Command::new("sleep").arg("30").spawn().unwrap();
        fs::write(&account.pid_file, format!("{}\n", launcher.id())).unwrap();
        account.restart().unwrap();
        assert_eq!(launcher.wait().unwrap().signal(), Some(1));
    }

    #[test]
    fn a_long_value_from_outside_is_cut_short() {
        let shown = printable(&"x".repeat(70 * 1024));
        assert_eq!(shown.len(), 303);
        assert!(shown.ends_with("..."));
        assert_eq!(printable(&"x".repeat(300)), "x".repeat(300));
    }

    #[test]
    fn control_characters_cannot_add_lines_to_the_status() {
        assert_eq!(printable("a\nslot: b\r\x1b[2J"), "a?slot: b??[2J");
        assert_eq!(printable("x\u{2028}y\u{202e}z"), "x?y?z");
    }
}
