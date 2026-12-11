//! The update agent: one Uptane check, the install into the free slot, the
//! trial of the new image, and the automatic rollback if it never reports
//! itself healthy (DECISIONS D23).

use std::fmt;
use std::io;
use std::os::unix::process::CommandExt;
use std::path::PathBuf;
use std::process::Command;

use uptane_core::{
    ApprovedImage, Client, Error, FetchError, Fetcher, MetadataFile, Outcome, RepositoryKind,
    UtcTime, Vehicle,
};

use crate::config::Config;
use crate::http::{Endpoint, HttpError};
use crate::slots::{Slots, WriteError};
use crate::state::{Image, State, StateError, Trial};

/// Restarts the service that runs the installed image.
pub trait Services {
    /// Makes the service start again from `current`.
    ///
    /// # Errors
    ///
    /// Any failure to stop the running service.
    fn restart(&mut self) -> io::Result<()>;
}

/// The service's own account. Restarting sends SIGHUP to every process of
/// that account, as that account: the image running now ends, and the
/// service's launcher, which SLM keeps running, starts the image `current`
/// points at (DECISIONS D25). The agent never needs root for this, and can
/// signal no other account.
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
    /// The image on trial missed its deadline; the previous image runs again.
    RolledBack(String),
    /// A health report arrived with no trial running.
    NoTrial,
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
                "ROLLED BACK: {name} did not report healthy in time; the previous image runs again"
            ),
            Self::NoTrial => f.write_str("health report ignored: no image is on trial"),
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
}

impl<S: Services> Updater<S> {
    /// Opens the agent from its configuration: the provisioned Root
    /// metadata, and the state the factory or the last run left.
    ///
    /// # Errors
    ///
    /// [`AgentError::Provisioning`] if a file is missing or invalid.
    pub fn open(config: Config, services: S) -> Result<Self, AgentError> {
        let read = |path: &PathBuf| {
            std::fs::read(path)
                .map_err(|e| AgentError::Provisioning(format!("{}: {e}", path.display())))
        };
        let director_root = read(&config.director_root)?;
        let image_root = read(&config.image_root)?;
        let state = State::load(&config.state_dir.join("state.json"))?;

        let mut vehicle = Vehicle::new(&config.vehicle);
        let installed = state.installed.as_ref().map(Image::to_installed);
        vehicle.add_ecu(config.ecu.clone(), config.hardware_id.clone(), installed);
        let patterns: Vec<&str> = config.image_patterns.iter().map(String::as_str).collect();
        vehicle.allow_images(&config.ecu, &patterns);
        let client = Client::new(&director_root, &image_root, vehicle)
            .map_err(|e| AgentError::Provisioning(e.to_string()))?;

        let endpoint = |url: &str| {
            Endpoint::parse(url, config.timeout)
                .map_err(|e| AgentError::Provisioning(e.to_string()))
        };
        Ok(Self {
            director: endpoint(&config.director_url)?,
            image: endpoint(&config.image_url)?,
            slots: Slots::new(&config.state_dir),
            client,
            state,
            config,
            services,
        })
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
            return Ok(Event::TrialRunning(trial.image.filename.clone()));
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
                Some(image) => self.install(image, now)?,
                None => Event::UpToDate,
            },
            Err(Error::Fetch { file, reason }) => Event::Unreachable(format!("{file}: {reason}")),
            Err(error) => Event::Refused(error),
        };
        // The trial is saved before `current` switches: after a crash in
        // between, the trial times out and switches back, which is safe.
        self.record(&event)?;
        if matches!(event, Event::Installed(_)) {
            self.slots.activate(self.state.active)?;
            self.restart_service()?;
        }
        Ok(event)
    }

    /// Takes a health report from the service running the image.
    ///
    /// # Errors
    ///
    /// [`AgentError::Io`] if the state cannot be saved.
    pub fn healthy(&mut self) -> Result<Event, AgentError> {
        let Some(trial) = self.state.trial.take() else {
            return Ok(Event::NoTrial);
        };
        let event = match self
            .client
            .record_installed_image(&self.config.ecu, trial.image.to_installed())
        {
            Ok(()) => {
                let name = trial.image.filename.clone();
                self.state.installed = Some(trial.image);
                Event::Confirmed(name)
            }
            Err(error) => Event::Refused(error),
        };
        self.record(&event)?;
        Ok(event)
    }

    /// Ends a trial whose deadline has passed by switching back to the
    /// previous image. Call it periodically; it does nothing otherwise.
    ///
    /// # Errors
    ///
    /// [`AgentError::Io`] if the slot or the state cannot be switched.
    pub fn tick(&mut self, system_now: i64) -> Result<Option<Event>, AgentError> {
        let now = self.trusted_now(system_now);
        match &self.state.trial {
            Some(trial) if now >= trial.deadline => {}
            _ => return Ok(None),
        }
        let Some(trial) = self.state.trial.take() else {
            return Ok(None);
        };
        let previous = self.state.active.other();
        self.slots.activate(previous)?;
        self.state.active = previous;
        self.state.installed = trial.previous;
        self.state.failed.push(trial.image.digest());
        let event = Event::RolledBack(trial.image.filename);
        self.record(&event)?;
        self.restart_service()?;
        Ok(Some(event))
    }

    /// A plain-text status for people and tools.
    pub fn status(&self) -> String {
        let installed = self.state.installed.as_ref().map_or_else(
            || "nothing".to_owned(),
            |image| format!("{} (release {})", image.filename, image.release_counter),
        );
        let trial = self.state.trial.as_ref().map_or_else(String::new, |trial| {
            format!(
                "on trial: {} until {}\n",
                trial.image.filename,
                UtcTime::from_unix_seconds(trial.deadline)
            )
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

    /// Downloads an approved image into the free slot, switches to it and
    /// starts its trial.
    fn install(&mut self, approved: &ApprovedImage, now: i64) -> Result<Event, AgentError> {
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
            Err(WriteError::Refused(error)) => return Ok(Event::Refused(error)),
            Err(WriteError::Io(error)) => {
                return Ok(Event::Unreachable(format!("{}: {error}", image.filename)))
            }
        }
        self.state.active = free;
        let name = image.filename.clone();
        self.state.trial = Some(Trial {
            deadline: now
                .saturating_add(i64::try_from(self.config.trial.as_secs()).unwrap_or(i64::MAX)),
            previous: self.state.installed.take(),
            image,
        });
        Ok(Event::Installed(name))
    }

    /// The time to check against: the system clock, but never earlier than
    /// a time already trusted, so a clock set back cannot revive expired
    /// metadata (DECISIONS D6).
    fn trusted_now(&mut self, system_now: i64) -> i64 {
        self.state.trusted_time = self.state.trusted_time.max(system_now);
        self.state.trusted_time
    }

    fn record(&mut self, event: &Event) -> Result<(), AgentError> {
        self.state.last_event = event.to_string();
        self.save()
    }

    fn save(&self) -> Result<(), AgentError> {
        Ok(self.state.save(&self.config.state_dir.join("state.json"))?)
    }

    /// Asks the service manager to restart the image's service. A failure is
    /// noted but not fatal: if the new image never runs, its trial times out
    /// and the previous image comes back.
    fn restart_service(&mut self) -> Result<(), AgentError> {
        if let Err(error) = self.services.restart() {
            self.state.last_event = format!("{}; restart failed: {error}", self.state.last_event);
            self.save()?;
        }
        Ok(())
    }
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
