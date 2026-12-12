//! What the updater remembers across restarts, kept in `state.json`.

use std::collections::BTreeMap;
use std::fmt::{self, Write as _};
use std::io;
use std::path::Path;

use serde_json::{json, Map, Value};
use uptane_core::{ApprovedImage, EcuSerial, HashAlgorithm, Hashes, InstalledImage, SavedState};

use crate::files;

/// One of the two image slots (A/B).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Slot {
    /// Slot A.
    A,
    /// Slot B.
    B,
}

impl Slot {
    /// The other slot.
    pub fn other(self) -> Self {
        match self {
            Self::A => Self::B,
            Self::B => Self::A,
        }
    }

    /// The slot's file name in the state directory.
    pub fn file_name(self) -> &'static str {
        match self {
            Self::A => "slot-a",
            Self::B => "slot-b",
        }
    }

    fn parse(text: &str) -> Option<Self> {
        match text {
            "a" => Some(Self::A),
            "b" => Some(Self::B),
            _ => None,
        }
    }
}

impl fmt::Display for Slot {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::A => "a",
            Self::B => "b",
        })
    }
}

/// An image as installed: enough to rebuild the core's [`InstalledImage`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Image {
    /// The image's filename in the repositories.
    pub filename: String,
    /// Its length in bytes.
    pub length: u64,
    /// Its hashes, as signed.
    pub hashes: Hashes,
    /// Its release counter.
    pub release_counter: u64,
}

impl Image {
    /// The image an approval describes.
    pub fn approved(image: &ApprovedImage) -> Self {
        Self {
            filename: image.filename().to_owned(),
            length: image.length(),
            hashes: image.hashes().clone(),
            release_counter: image.release_counter(),
        }
    }

    /// The core's view of this image.
    pub fn to_installed(&self) -> InstalledImage {
        InstalledImage::new(
            &self.filename,
            self.length,
            self.hashes.clone(),
            self.release_counter,
        )
    }

    /// A stable identity for the image's contents: its hashes in hex.
    pub fn digest(&self) -> String {
        self.hashes
            .iter()
            .map(|(algorithm, digest)| format!("{algorithm}:{}", hex(digest)))
            .collect::<Vec<_>>()
            .join(",")
    }

    fn to_json(&self) -> Value {
        let hashes: Map<String, Value> = self
            .hashes
            .iter()
            .map(|(algorithm, digest)| (algorithm.name().to_owned(), json!(hex(digest))))
            .collect();
        json!({
            "filename": self.filename,
            "length": self.length,
            "hashes": hashes,
            "release_counter": self.release_counter,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        let digests = value
            .get("hashes")?
            .as_object()?
            .iter()
            .map(|(name, digest)| Some((HashAlgorithm::from_name(name)?, unhex(digest.as_str()?)?)))
            .collect::<Option<Vec<_>>>()?;
        Some(Self {
            filename: value.get("filename")?.as_str()?.to_owned(),
            length: value.get("length")?.as_u64()?,
            hashes: Hashes::new(digests)?,
            release_counter: value.get("release_counter")?.as_u64()?,
        })
    }
}

/// Everything the updater keeps across restarts.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct State {
    /// The slot `current` must point at: the trial image's slot during a
    /// trial, otherwise the installed image's. The link is brought into line
    /// with this whenever they differ (DECISIONS D23).
    pub active: Slot,
    /// The last image that reported itself healthy, if any. A trial never
    /// changes it; only a confirmed trial replaces it.
    pub installed: Option<Image>,
    /// An image switched in and not yet confirmed, if any.
    pub trial: Option<Image>,
    /// How many trial windows the image on trial has started, across
    /// restarts; the agent rolls back rather than start too many.
    pub trial_windows: u32,
    /// Digests of images that failed their trial; never installed again.
    pub failed: Vec<String>,
    /// The latest time the updater has trusted, in Unix seconds. The clock
    /// it uses never goes back past this (DECISIONS D6).
    pub trusted_time: i64,
    /// The counter of the last version manifest signed. Each new one is one
    /// higher, so the Director can refuse a replayed report (DECISIONS D30).
    pub report_counter: u64,
    /// What the last check or event did, for people and tools to read.
    pub last_event: String,
}

/// A state file that could not be read.
#[derive(Debug)]
pub enum StateError {
    /// The file could not be read or written.
    Io(io::Error),
    /// The file is not a state file.
    Malformed,
}

impl fmt::Display for StateError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(error) => write!(f, "state file: {error}"),
            Self::Malformed => f.write_str("state file is malformed"),
        }
    }
}

impl std::error::Error for StateError {}

impl From<io::Error> for StateError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

impl State {
    /// Reads `path`.
    ///
    /// # Errors
    ///
    /// [`StateError`] if the file is missing, unreadable or malformed. The
    /// updater does not guess a state: a factory-provisioned file is required.
    pub fn load(path: &Path) -> Result<Self, StateError> {
        let bytes = std::fs::read(path)?;
        let value: Value = serde_json::from_slice(&bytes).map_err(|_| StateError::Malformed)?;
        Self::from_json(&value).ok_or(StateError::Malformed)
    }

    /// Writes `path` atomically.
    ///
    /// # Errors
    ///
    /// Any I/O error; the previous file is then untouched.
    pub fn save(&self, path: &Path) -> Result<(), StateError> {
        files::write_atomically(path, self.to_json().to_string().as_bytes())?;
        Ok(())
    }

    /// The state as JSON.
    pub fn to_json(&self) -> Value {
        json!({
            "active": self.active.to_string(),
            "installed": self.installed.as_ref().map(Image::to_json),
            "trial": self.trial.as_ref().map(Image::to_json),
            "trial_windows": self.trial_windows,
            "failed": self.failed,
            "trusted_time": self.trusted_time,
            "report_counter": self.report_counter,
            "last_event": self.last_event,
        })
    }

    fn from_json(value: &Value) -> Option<Self> {
        let optional_image = |field: Option<&Value>| match field {
            None | Some(Value::Null) => Some(None),
            Some(image) => Image::from_json(image).map(Some),
        };
        Some(Self {
            active: Slot::parse(value.get("active")?.as_str()?)?,
            installed: optional_image(value.get("installed"))?,
            trial: optional_image(value.get("trial"))?,
            trial_windows: u32::try_from(value.get("trial_windows")?.as_u64()?).ok()?,
            failed: value
                .get("failed")?
                .as_array()?
                .iter()
                .map(|digest| digest.as_str().map(str::to_owned))
                .collect::<Option<_>>()?,
            trusted_time: value.get("trusted_time")?.as_i64()?,
            report_counter: value.get("report_counter")?.as_u64()?,
            last_event: value.get("last_event")?.as_str()?.to_owned(),
        })
    }
}

/// Reads the verified metadata saved by [`save_trusted`], or `None` if the
/// file does not exist yet (a car that has not checked for updates).
///
/// # Errors
///
/// [`StateError`] if the file exists but cannot be read or is malformed.
pub fn load_trusted(path: &Path) -> Result<Option<SavedState>, StateError> {
    let bytes = match std::fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error.into()),
    };
    let value: Value = serde_json::from_slice(&bytes).map_err(|_| StateError::Malformed)?;
    let files = |name: &str| -> Option<BTreeMap<String, Vec<u8>>> {
        value
            .get(name)?
            .as_object()?
            .iter()
            .map(|(file, bytes)| Some((file.clone(), unhex(bytes.as_str()?)?)))
            .collect()
    };
    let release_floors = value
        .get("release_floors")
        .and_then(Value::as_object)
        .and_then(|floors| {
            floors
                .iter()
                .map(|(ecu, floor)| Some((EcuSerial::new(ecu)?, floor.as_u64()?)))
                .collect()
        });
    match (files("director"), files("image"), release_floors) {
        (Some(director), Some(image), Some(release_floors)) => Ok(Some(SavedState {
            director,
            image,
            release_floors,
        })),
        _ => Err(StateError::Malformed),
    }
}

/// Writes the client's verified metadata to `path` atomically (DECISIONS D26).
///
/// # Errors
///
/// Any I/O error; the previous file is then untouched.
pub fn save_trusted(path: &Path, saved: &SavedState) -> Result<(), StateError> {
    let files = |files: &BTreeMap<String, Vec<u8>>| -> Map<String, Value> {
        files
            .iter()
            .map(|(name, bytes)| (name.clone(), json!(hex(bytes))))
            .collect()
    };
    let floors: Map<String, Value> = saved
        .release_floors
        .iter()
        .map(|(ecu, floor)| (ecu.as_str().to_owned(), json!(floor)))
        .collect();
    let value = json!({
        "director": files(&saved.director),
        "image": files(&saved.image),
        "release_floors": floors,
    });
    files::write_atomically(path, value.to_string().as_bytes())?;
    Ok(())
}

/// Lowercase hex.
pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().fold(String::new(), |mut out, byte| {
        // Writing to a String cannot fail.
        let _ = write!(out, "{byte:02x}");
        out
    })
}

fn unhex(text: &str) -> Option<Vec<u8>> {
    if text.len() % 2 != 0 {
        return None;
    }
    (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(text.get(i..i.checked_add(2)?)?, 16).ok())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn image(name: &str, counter: u64) -> Image {
        Image {
            filename: name.to_owned(),
            length: 12,
            hashes: Hashes::new([(HashAlgorithm::Sha256, vec![0xab; 32])]).unwrap(),
            release_counter: counter,
        }
    }

    #[test]
    fn survives_a_round_trip_through_the_file() {
        let dir = crate::testing::TempDir::new("state");
        let path = dir.path().join("state.json");
        let state = State {
            active: Slot::B,
            installed: Some(image("dashboard-v2.img", 2)),
            trial: Some(image("dashboard-v3.img", 3)),
            trial_windows: 2,
            failed: vec!["sha256:00".to_owned()],
            trusted_time: 1_796_999_000,
            report_counter: 7,
            last_event: "installed dashboard-v3.img".to_owned(),
        };
        state.save(&path).unwrap();
        assert_eq!(State::load(&path).unwrap(), state);
    }

    #[test]
    fn saved_metadata_survives_a_round_trip_and_may_be_absent() {
        let dir = crate::testing::TempDir::new("trusted");
        let path = dir.path().join("trusted.json");
        assert_eq!(load_trusted(&path).unwrap(), None);
        let mut saved = SavedState::default();
        saved
            .director
            .insert("root.json".to_owned(), b"{\"signed\": 1}".to_vec());
        saved
            .image
            .insert("timestamp.json".to_owned(), vec![0, 255]);
        saved
            .release_floors
            .insert(EcuSerial::new("dash-01").unwrap(), 3);
        save_trusted(&path, &saved).unwrap();
        assert_eq!(load_trusted(&path).unwrap(), Some(saved));
        std::fs::write(&path, br#"{"director": {}}"#).unwrap();
        assert!(matches!(load_trusted(&path), Err(StateError::Malformed)));
    }

    #[test]
    fn refuses_a_malformed_file() {
        let dir = crate::testing::TempDir::new("state-bad");
        let path = dir.path().join("state.json");
        std::fs::write(&path, br#"{"active": "c"}"#).unwrap();
        assert!(matches!(State::load(&path), Err(StateError::Malformed)));
        assert!(matches!(
            State::load(&dir.path().join("missing")),
            Err(StateError::Io(_))
        ));
    }

    #[test]
    fn hex_round_trips_and_rejects_odd_input() {
        assert_eq!(unhex(&hex(&[0, 15, 255])), Some(vec![0, 15, 255]));
        assert_eq!(unhex("abc"), None);
        assert_eq!(unhex("zz"), None);
    }
}
