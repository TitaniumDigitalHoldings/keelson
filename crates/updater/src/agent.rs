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

/// The service's own account. Restarting sends SIGHUP to every process of
/// that account, as that account: the service's launcher, which SLM keeps
/// running, stops the image it runs and starts the one `current` points at
/// (DECISIONS D25). The agent never needs root for this, and can signal no
/// other account.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ServiceAccount {
    /// The service's user ID (a C `int`, as QNX's `uid_t` is signed).
    pub uid: i32,
    /// The service's group ID.
    pub gid: i32,
}

impl Services for ServiceAccount {
    fn restart(&mut self) -> io::Result<()> {
        // std takes IDs as i32 on QNX, where this is the identity, and as u32
        // on other systems, where a negative ID is refused.
        let out_of_range = |_| io::Error::new(io::ErrorKind::InvalidInput, "negative account ID");
        let uid = self.uid.try_into().map_err(out_of_range)?;
        let gid = self.gid.try_into().map_err(out_of_range)?;
        // `kill -1` reaches every process this account may signal, which on
        // QNX includes the sending shell itself, so the shell ignores SIGHUP.
        let status = Command::new("/bin/sh")
            .args(["-c", "trap '' HUP; kill -s HUP -- -1"])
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
    /// image, and set afresh after a restart.
    trial_ends: Option<Instant>,
}

impl<S: Services> Updater<S> {
    /// Opens the agent: the state the factory or the last run left, the
    /// verified metadata saved by the last run or else the factory Root
    /// files, and `current` brought into line with the state.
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

        let provisioning = |e: Error| AgentError::Provisioning(e.to_string());
        let client = match state::load_trusted(&config.state_dir.join("trusted.json"))? {
            Some(saved) => Client::restore(&saved, vehicle).map_err(provisioning)?,
            None => {
                let read = |path: &PathBuf| {
                    std::fs::read(path)
                        .map_err(|e| AgentError::Provisioning(format!("{}: {e}", path.display())))
                };
                let director_root = read(&config.director_root)?;
                let image_root = read(&config.image_root)?;
                Client::new(&director_root, &image_root, vehicle).map_err(provisioning)?
            }
        };
        let endpoint = |url: &str| {
            Endpoint::parse(url, config.timeout)
                .map_err(|e| AgentError::Provisioning(e.to_string()))
        };
        let updater = Self {
            director: endpoint(&config.director_url)?,
            image: endpoint(&config.image_url)?,
            slots: Slots::new(&config.state_dir),
            client,
            state,
            config,
            services,
            trial_ends: None,
        };
        // The service starts after the agent, so it will run what the link says.
        updater.align_link()?;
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
    /// trial, and ends a trial whose window has passed by switching back to
    /// the installed image.
    ///
    /// # Errors
    ///
    /// [`AgentError::Io`] if the state or the link cannot be written; the
    /// next tick tries again.
    pub fn tick(&mut self, now: Instant) -> Result<Option<Event>, AgentError> {
        if self.align_link()? {
            self.restart_service()?;
        }
        let Some(trial) = &self.state.trial else {
            self.trial_ends = None;
            return Ok(None);
        };
        match self.trial_ends {
            None => {
                self.trial_ends = now.checked_add(self.config.trial);
                return Ok(None);
            }
            Some(end) if now < end => return Ok(None),
            Some(_) => {}
        }
        let event = Event::RolledBack(trial.filename.clone());
        let mut next = self.state.clone();
        next.failed.push(trial.digest());
        next.trial = None;
        next.active = self.state.active.other();
        next.last_event = printable(&event.to_string());
        self.save_state(&next)?;
        self.state = next;
        self.trial_ends = None;
        self.slots.activate(self.state.active)?;
        self.restart_service()?;
        Ok(Some(event))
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
            "vehicle: {}\necu: {} ({})\ninstalled: {installed}\nslot: {}\n{trial}last: {}\n",
            self.config.vehicle,
            self.config.ecu,
            self.config.hardware_id,
            self.state.active,
            self.state.last_event
        )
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
        self.trial_ends = None;
        Ok(Event::Installed(name))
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

/// `text` with every control character replaced by `?`.
fn printable(text: &str) -> String {
    text.chars()
        .map(|c| if c.is_control() { '?' } else { c })
        .collect()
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
    use super::printable;

    #[test]
    fn control_characters_cannot_add_lines_to_the_status() {
        assert_eq!(printable("a\nslot: b\r\x1b[2J"), "a?slot: b??[2J");
    }
}
