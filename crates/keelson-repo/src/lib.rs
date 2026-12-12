//! Host-side Uptane repositories for Keelson's demo and tests: Ed25519 keys,
//! metadata signed over canonical JSON, and the Root, Targets, Snapshot and
//! Timestamp files of one repository, kept in memory and written to disk.
//!
//! This is demo tooling, not a production repository: every role has one
//! key and the Root key is not kept offline (DECISIONS D20).

#![forbid(unsafe_code)]
// Tests may use unchecked arithmetic (RULEBOOK R2); library code may not.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

pub mod manifest;

use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};
use sha2::{Digest, Sha256, Sha512};
use uptane_core::{canonical_json, FloatNotAllowed};

/// An Ed25519 signing key. Its key ID is the hex of its public key.
#[derive(Debug, Clone)]
pub struct Key {
    signing: SigningKey,
}

impl Key {
    /// The key with this 32-byte seed.
    pub fn from_seed(seed: [u8; 32]) -> Self {
        Self {
            signing: SigningKey::from_bytes(&seed),
        }
    }

    /// A new key from the operating system's random source, read directly
    /// from `/dev/urandom` (RULEBOOK S7).
    ///
    /// # Errors
    ///
    /// If `/dev/urandom` cannot be read.
    pub fn generate() -> io::Result<Self> {
        let mut seed = [0_u8; 32];
        File::open("/dev/urandom")?.read_exact(&mut seed)?;
        Ok(Self::from_seed(seed))
    }

    /// The seed, to store the key.
    pub fn seed(&self) -> [u8; 32] {
        self.signing.to_bytes()
    }

    /// The key ID: the public key in hex.
    pub fn id(&self) -> String {
        hex(&self.signing.verifying_key().to_bytes())
    }

    /// The public key as Root metadata lists it.
    pub fn public_json(&self) -> Value {
        json!({
            "keytype": "ed25519",
            "scheme": "ed25519",
            "keyval": {"public": self.id()},
        })
    }

    fn sign_hex(&self, message: &[u8]) -> String {
        hex(&self.signing.sign(message).to_bytes())
    }
}

/// Signs `signed` with each key and wraps it in a metadata file.
///
/// # Errors
///
/// [`FloatNotAllowed`] if `signed` holds a floating point number, which
/// canonical JSON cannot encode.
pub fn sign(signed: &Value, keys: &[&Key]) -> Result<Vec<u8>, FloatNotAllowed> {
    let canonical = canonical_json(signed)?;
    let signatures: Vec<Value> = keys
        .iter()
        .map(|key| json!({"keyid": key.id(), "sig": key.sign_hex(&canonical)}))
        .collect();
    Ok(json!({"signatures": signatures, "signed": signed})
        .to_string()
        .into_bytes())
}

/// The SHA-256 and SHA-512 hashes of `content`, as metadata lists them.
pub fn hashes(content: &[u8]) -> Value {
    json!({
        "sha256": hex(&Sha256::digest(content)),
        "sha512": hex(&Sha512::digest(content)),
    })
}

/// An Image repository entry for `content`, built for `hardware`.
pub fn image_target(content: &[u8], hardware: &str, release_counter: u64) -> Value {
    json!({
        "length": content.len(),
        "hashes": hashes(content),
        "custom": {"hardwareIds": [hardware], "releaseCounter": release_counter},
    })
}

/// A Director entry assigning `content` to ECU `ecu` of hardware `hardware`.
pub fn director_target(content: &[u8], ecu: &str, hardware: &str, release_counter: u64) -> Value {
    json!({
        "length": content.len(),
        "hashes": hashes(content),
        "custom": {
            "ecuIdentifiers": {ecu: {"hardwareId": hardware}},
            "releaseCounter": release_counter,
        },
    })
}

/// The keys of one repository, one per role.
#[derive(Debug, Clone)]
pub struct RoleKeys {
    /// Signs Root metadata.
    pub root: Key,
    /// Signs Timestamp metadata.
    pub timestamp: Key,
    /// Signs Snapshot metadata.
    pub snapshot: Key,
    /// Signs top-level Targets metadata.
    pub targets: Key,
}

impl RoleKeys {
    /// Loads the four keys from `dir`, creating any that are missing.
    /// Each file holds one seed in hex.
    ///
    /// # Errors
    ///
    /// Any I/O error, or a key file that is not 64 hex digits.
    pub fn load_or_generate(dir: &Path) -> io::Result<Self> {
        fs::create_dir_all(dir)?;
        let key = |role: &str| load_or_generate_key(&dir.join(format!("{role}.seed")));
        Ok(Self {
            root: key("root")?,
            timestamp: key("timestamp")?,
            snapshot: key("snapshot")?,
            targets: key("targets")?,
        })
    }
}

/// Loads the key whose seed `path` holds in hex, or creates the key and the
/// file if there is none. Only the owner may read the file.
///
/// # Errors
///
/// Any I/O error, or a file that is not 64 hex digits.
pub fn load_or_generate_key(path: &Path) -> io::Result<Key> {
    match fs::read_to_string(path) {
        Ok(text) => {
            let seed = unhex(text.trim())
                .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
                .ok_or_else(|| {
                    io::Error::new(io::ErrorKind::InvalidData, path.display().to_string())
                })?;
            // Seeds written before they were made private get the same mode.
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
            Ok(Key::from_seed(seed))
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let key = Key::generate()?;
            // Only the owner may read a private key.
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)?;
            file.write_all(hex(&key.seed()).as_bytes())?;
            Ok(key)
        }
        Err(error) => Err(error),
    }
}

/// One Uptane repository: its keys, the version of its latest metadata, and
/// every file it serves.
#[derive(Debug, Clone)]
pub struct Repository {
    keys: RoleKeys,
    expires: String,
    version: u64,
    files: BTreeMap<String, Vec<u8>>,
}

impl Repository {
    /// A repository that publishes `1.root.json` and signs every file with
    /// expiry `expires` (an RFC 3339 UTC time such as `2027-06-01T00:00:00Z`).
    ///
    /// # Errors
    ///
    /// As for [`sign`].
    pub fn new(keys: RoleKeys, expires: &str) -> Result<Self, FloatNotAllowed> {
        let mut repository = Self {
            keys,
            expires: expires.to_owned(),
            version: 0,
            files: BTreeMap::new(),
        };
        let root = sign(&repository.root_signed(), &[&repository.keys.root])?;
        repository.files.insert("1.root.json".to_owned(), root);
        Ok(repository)
    }

    /// The Root metadata to provision in the vehicle.
    pub fn root(&self) -> &[u8] {
        self.files.get("1.root.json").map_or(&[], Vec::as_slice)
    }

    /// The version of the latest Targets, Snapshot and Timestamp.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Every file the repository serves, by name.
    pub fn files(&self) -> &BTreeMap<String, Vec<u8>> {
        &self.files
    }

    /// Replaces or adds a served file, for example a tampered copy.
    pub fn put(&mut self, name: &str, bytes: Vec<u8>) {
        self.files.insert(name.to_owned(), bytes);
    }

    /// Publishes `targets` (filename to target entry) as the next version of
    /// Targets, Snapshot and Timestamp.
    ///
    /// # Errors
    ///
    /// As for [`sign`].
    pub fn publish(&mut self, targets: Value) -> Result<(), FloatNotAllowed> {
        let expires = self.expires.clone();
        self.publish_expiring(targets, &expires)
    }

    /// Like [`Repository::publish`], with a different expiry for this
    /// version only.
    ///
    /// # Errors
    ///
    /// As for [`sign`].
    pub fn publish_expiring(
        &mut self,
        targets: Value,
        expires: &str,
    ) -> Result<(), FloatNotAllowed> {
        self.version = self.version.saturating_add(1);
        let version = self.version;
        let targets = json!({
            "_type": "targets", "spec_version": "1.0.0", "version": version,
            "expires": expires, "targets": targets,
        });
        let targets = sign(&targets, &[&self.keys.targets])?;
        let snapshot = json!({
            "_type": "snapshot", "spec_version": "1.0.0", "version": version,
            "expires": expires, "meta": {"targets.json": {"version": version}},
        });
        let snapshot = sign(&snapshot, &[&self.keys.snapshot])?;
        let timestamp = json!({
            "_type": "timestamp", "spec_version": "1.0.0", "version": version,
            "expires": expires,
            "meta": {"snapshot.json": {
                "version": version,
                "length": snapshot.len(),
                "hashes": {"sha256": hex(&Sha256::digest(&snapshot))},
            }},
        });
        let timestamp = sign(&timestamp, &[&self.keys.timestamp])?;
        self.files.insert("targets.json".to_owned(), targets);
        self.files.insert("snapshot.json".to_owned(), snapshot);
        self.files.insert("timestamp.json".to_owned(), timestamp);
        Ok(())
    }

    /// Writes every file into `dir`, which is created if needed.
    ///
    /// # Errors
    ///
    /// Any I/O error.
    pub fn write_to(&self, dir: &Path) -> io::Result<()> {
        for (name, bytes) in &self.files {
            let path = dir.join(name);
            if let Some(parent) = path.parent() {
                fs::create_dir_all(parent)?;
            }
            fs::write(path, bytes)?;
        }
        Ok(())
    }

    fn root_signed(&self) -> Value {
        let keys = &self.keys;
        let mut public = Map::new();
        for key in [&keys.root, &keys.timestamp, &keys.snapshot, &keys.targets] {
            public.insert(key.id(), key.public_json());
        }
        let role = |key: &Key| json!({"keyids": [key.id()], "threshold": 1});
        json!({
            "_type": "root", "spec_version": "1.0.0", "version": 1,
            "expires": self.expires, "consistent_snapshot": false,
            "keys": public,
            "roles": {
                "root": role(&keys.root),
                "timestamp": role(&keys.timestamp),
                "snapshot": role(&keys.snapshot),
                "targets": role(&keys.targets),
            },
        })
    }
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
    use uptane_core::{Client, EcuSerial, HardwareId, Outcome, UtcTime, Vehicle};

    fn keys(first: u8) -> RoleKeys {
        RoleKeys {
            root: Key::from_seed([first; 32]),
            timestamp: Key::from_seed([first + 1; 32]),
            snapshot: Key::from_seed([first + 2; 32]),
            targets: Key::from_seed([first + 3; 32]),
        }
    }

    struct Memory<'a>(&'a Repository, &'a Repository);

    impl uptane_core::Fetcher for Memory<'_> {
        fn fetch(
            &mut self,
            repository: uptane_core::RepositoryKind,
            file: &uptane_core::MetadataFile,
            _max_bytes: usize,
        ) -> Result<Vec<u8>, uptane_core::FetchError> {
            let source = match repository {
                uptane_core::RepositoryKind::Director => self.0,
                uptane_core::RepositoryKind::Image => self.1,
            };
            source
                .files()
                .get(&file.file_name())
                .cloned()
                .ok_or(uptane_core::FetchError::NotFound)
        }
    }

    #[test]
    fn the_core_approves_what_this_crate_signs() {
        let image_bytes = b"dashboard v2";
        let mut image = Repository::new(keys(10), "2027-06-01T00:00:00Z").unwrap();
        image
            .publish(json!({"dashboard-v2.img": image_target(image_bytes, "dash-hw", 2)}))
            .unwrap();
        let mut director = Repository::new(keys(20), "2027-06-01T00:00:00Z").unwrap();
        director
            .publish(
                json!({"dashboard-v2.img": director_target(image_bytes, "dash-01", "dash-hw", 2)}),
            )
            .unwrap();

        let mut vehicle = Vehicle::new("VIN1");
        vehicle.add_ecu(
            EcuSerial::new("dash-01").unwrap(),
            HardwareId::new("dash-hw").unwrap(),
            None,
        );
        let mut client = Client::new(director.root(), image.root(), vehicle).unwrap();
        let now = UtcTime::parse("2026-12-14T00:00:00Z").unwrap();
        let outcome = client.update(&mut Memory(&director, &image), now).unwrap();
        let Outcome::Install(images) = outcome else {
            panic!("{outcome:?}")
        };
        assert_eq!(images[0].filename(), "dashboard-v2.img");
    }

    #[test]
    fn keys_are_stored_and_loaded_back() {
        let dir = std::env::temp_dir().join(format!("keelson-repo-keys-{}", std::process::id()));
        let first = RoleKeys::load_or_generate(&dir).unwrap();
        let second = RoleKeys::load_or_generate(&dir).unwrap();
        assert_eq!(first.root.id(), second.root.id());
        assert_ne!(first.root.id(), first.targets.id());
        fs::remove_dir_all(dir).unwrap();
    }
}
