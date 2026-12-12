//! The vehicle's updater configuration, read from a JSON file.

use std::fmt;
use std::path::PathBuf;
use std::time::Duration;

use serde_json::Value;
use uptane_core::{EcuSerial, HardwareId};

/// What the updater needs to know about its vehicle and its repositories.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Config {
    /// The vehicle identifier, for example the VIN.
    pub vehicle: String,
    /// The ECU this updater installs images on.
    pub ecu: EcuSerial,
    /// That ECU's hardware identifier.
    pub hardware_id: HardwareId,
    /// Image filename patterns the ECU accepts (Uptane 5.4.3.4 step 4).
    pub image_patterns: Vec<String>,
    /// Base URL of the Director repository.
    pub director_url: String,
    /// Base URL of the Image repository; images are under `targets/`.
    pub image_url: String,
    /// The Director Root metadata provisioned at the factory.
    pub director_root: PathBuf,
    /// The Image repository Root metadata provisioned at the factory.
    pub image_root: PathBuf,
    /// Where the updater keeps its state and the two image slots.
    pub state_dir: PathBuf,
    /// Timeout for each network operation.
    pub timeout: Duration,
    /// How long a newly installed image has to report itself healthy.
    pub trial: Duration,
    /// Where the service's launcher writes its process ID, so a restart
    /// signals that one process (DECISIONS D25).
    pub launcher_pid_file: PathBuf,
    /// The ECU's own Ed25519 key, a 32-byte seed in hex, which signs its
    /// version manifests (DECISIONS D30).
    pub ecu_key: PathBuf,
}

/// A configuration file that is not valid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigError(String);

impl fmt::Display for ConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "configuration: {}", self.0)
    }
}

impl std::error::Error for ConfigError {}

impl Config {
    /// Parses the configuration file's contents.
    ///
    /// # Errors
    ///
    /// [`ConfigError`] naming the first missing or malformed field.
    pub fn parse(bytes: &[u8]) -> Result<Self, ConfigError> {
        let value: Value =
            serde_json::from_slice(bytes).map_err(|e| ConfigError(format!("not JSON: {e}")))?;
        let text = |name: &str| -> Result<String, ConfigError> {
            value
                .get(name)
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .map(str::to_owned)
                .ok_or_else(|| ConfigError(format!("\"{name}\" must be a non-empty string")))
        };
        let seconds = |name: &str| -> Result<Duration, ConfigError> {
            value
                .get(name)
                .and_then(Value::as_u64)
                .filter(|&s| s > 0)
                .map(Duration::from_secs)
                .ok_or_else(|| ConfigError(format!("\"{name}\" must be a whole number above 0")))
        };
        let image_patterns = value
            .get("image_patterns")
            .and_then(Value::as_array)
            .and_then(|items| {
                items
                    .iter()
                    .map(|item| item.as_str().map(str::to_owned))
                    .collect::<Option<Vec<_>>>()
            })
            .filter(|patterns| !patterns.is_empty())
            .ok_or_else(|| {
                // An empty list would let the ECU accept any filename.
                ConfigError("\"image_patterns\" must be a non-empty list of strings".into())
            })?;
        let ecu = text("ecu")?;
        let hardware_id = text("hardware_id")?;
        Ok(Self {
            vehicle: text("vehicle")?,
            ecu: EcuSerial::new(&ecu).ok_or_else(|| ConfigError("empty ECU serial".into()))?,
            hardware_id: HardwareId::new(&hardware_id)
                .ok_or_else(|| ConfigError("empty hardware ID".into()))?,
            image_patterns,
            director_url: text("director_url")?,
            image_url: text("image_url")?,
            director_root: text("director_root")?.into(),
            image_root: text("image_root")?.into(),
            state_dir: text("state_dir")?.into(),
            timeout: seconds("timeout_seconds")?,
            trial: seconds("trial_seconds")?,
            launcher_pid_file: text("launcher_pid_file")?.into(),
            ecu_key: text("ecu_key")?.into(),
        })
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use super::*;

    pub fn sample() -> Value {
        serde_json::json!({
            "vehicle": "KEELSON0000000001",
            "ecu": "dash-01",
            "hardware_id": "qnx-x86_64-dash",
            "image_patterns": ["dashboard-*"],
            "director_url": "http://192.168.122.1:8080/director",
            "image_url": "http://192.168.122.1:8080/image",
            "director_root": "/etc/keelson/director-root.json",
            "image_root": "/etc/keelson/image-root.json",
            "state_dir": "/data/keelson",
            "timeout_seconds": 10,
            "trial_seconds": 15,
            "launcher_pid_file": "/data/dashboard/launcher.pid",
            "ecu_key": "/etc/keelson/ecu-key"
        })
    }

    #[test]
    fn reads_every_field() {
        let config = Config::parse(sample().to_string().as_bytes()).unwrap();
        assert_eq!(config.ecu.as_str(), "dash-01");
        assert_eq!(config.image_patterns, ["dashboard-*"]);
        assert_eq!(config.trial, Duration::from_secs(15));
        assert_eq!(config.state_dir, PathBuf::from("/data/keelson"));
        assert_eq!(config.ecu_key, PathBuf::from("/etc/keelson/ecu-key"));
    }

    #[test]
    fn names_the_field_that_is_wrong() {
        let mut value = sample();
        value["timeout_seconds"] = serde_json::json!(0);
        let error = Config::parse(value.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains("timeout_seconds"), "{error}");
        value = sample();
        value.as_object_mut().unwrap().remove("director_url");
        let error = Config::parse(value.to_string().as_bytes()).unwrap_err();
        assert!(error.to_string().contains("director_url"), "{error}");
    }
}
