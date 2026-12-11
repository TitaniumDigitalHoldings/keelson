//! Test repositories: real Ed25519 keys from fixed seeds, metadata signed
//! over canonical JSON exactly as a repository would, served from memory.

use std::collections::BTreeMap;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Value};
use sha2::{Digest, Sha256, Sha512};
use uptane_core::{
    canonical_json, Client, EcuSerial, Error, FetchError, Fetcher, HardwareId, HashAlgorithm,
    Hashes, MetadataFile, Outcome, RepositoryKind, UtcTime, Vehicle,
};

pub const EXPIRES: &str = "2027-01-01T00:00:00Z";
pub const VIN: &str = "TESTVIN0000000001";
pub const DASH_ECU: &str = "dash-01";
pub const DASH_HW: &str = "dash-hw";
pub const BRAKE_ECU: &str = "brake-01";
pub const BRAKE_HW: &str = "brake-hw";
pub const DASH_V2: &[u8] = b"dashboard service, version 2";
pub const DASH_V3: &[u8] = b"dashboard service, version 3";
pub const BRAKE_V5: &[u8] = b"brake controller, version 5";

/// The time every test runs at unless it says otherwise.
pub fn now() -> UtcTime {
    UtcTime::parse("2026-12-14T19:00:00Z").unwrap()
}

/// A day after every file the kit signs has expired.
pub fn after_expiry() -> UtcTime {
    UtcTime::parse("2027-01-02T00:00:00Z").unwrap()
}

/// The error an update cycle must fail with.
pub fn refused(result: Result<Outcome, Error>) -> Error {
    result.expect_err("the update should have been refused")
}

pub fn hex(bytes: &[u8]) -> String {
    const DIGITS: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::new();
    for &b in bytes {
        out.push(char::from(DIGITS[usize::from(b >> 4)]));
        out.push(char::from(DIGITS[usize::from(b & 15)]));
    }
    out
}

/// A signing key. Its key ID is the hex of its public key.
#[derive(Clone)]
pub struct Key {
    signing: SigningKey,
    pub id: String,
}

impl Key {
    pub fn new(seed: u8) -> Self {
        let signing = SigningKey::from_bytes(&[seed; 32]);
        let id = hex(&signing.verifying_key().to_bytes());
        Self { signing, id }
    }

    pub fn public_json(&self) -> Value {
        json!({
            "keytype": "ed25519",
            "scheme": "ed25519",
            "keyval": {"public": hex(&self.signing.verifying_key().to_bytes())}
        })
    }

    pub fn sign_hex(&self, message: &[u8]) -> String {
        hex(&self.signing.sign(message).to_bytes())
    }

    pub fn sign_raw(&self, message: &[u8]) -> [u8; 64] {
        self.signing.sign(message).to_bytes()
    }
}

/// Signs the `signed` part with each key and wraps it in a metadata file.
pub fn sign(signed: &Value, keys: &[&Key]) -> Vec<u8> {
    let canonical = canonical_json(signed).unwrap();
    let signatures: Vec<Value> = keys
        .iter()
        .map(|key| json!({"keyid": key.id, "sig": key.sign_hex(&canonical)}))
        .collect();
    serde_json::to_vec(&json!({"signatures": signatures, "signed": signed})).unwrap()
}

pub fn hashes(content: &[u8]) -> Value {
    json!({
        "sha256": hex(&Sha256::digest(content)),
        "sha512": hex(&Sha512::digest(content)),
    })
}

/// The same hashes as the core sees them, for images a test records as installed.
pub fn hashes_of(content: &[u8]) -> Hashes {
    Hashes::new([
        (HashAlgorithm::Sha256, Sha256::digest(content).to_vec()),
        (HashAlgorithm::Sha512, Sha512::digest(content).to_vec()),
    ])
    .unwrap()
}

/// An Image repository entry for `content`, built for `hardware`.
pub fn image_target(content: &[u8], hardware: &str, release_counter: u64) -> Value {
    json!({
        "length": content.len(),
        "hashes": hashes(content),
        "custom": {"hardwareIds": [hardware], "releaseCounter": release_counter}
    })
}

/// A Director entry assigning `content` to `ecu`.
pub fn director_target(content: &[u8], ecu: &str, hardware: &str, release_counter: u64) -> Value {
    json!({
        "length": content.len(),
        "hashes": hashes(content),
        "custom": {"ecuIdentifiers": {ecu: {"hardwareId": hardware}}, "releaseCounter": release_counter}
    })
}

/// One repository: its keys and the files it serves.
#[derive(Clone)]
pub struct Repo {
    pub root_keys: Vec<Key>,
    pub root_threshold: u64,
    pub timestamp_key: Key,
    pub snapshot_key: Key,
    pub targets_key: Key,
    pub root_version: u64,
    /// Version of the latest Timestamp, Snapshot and Targets; they move together.
    pub version: u64,
    /// Delegated role name to the version the next Snapshot lists.
    pub delegated: BTreeMap<String, u64>,
    pub files: BTreeMap<String, Vec<u8>>,
}

impl Repo {
    /// A repository whose keys come from seeds `seed` to `seed + 3`, with
    /// `1.root.json` published.
    pub fn new(seed: u8) -> Self {
        let mut repo = Self {
            root_keys: vec![Key::new(seed)],
            root_threshold: 1,
            timestamp_key: Key::new(seed + 1),
            snapshot_key: Key::new(seed + 2),
            targets_key: Key::new(seed + 3),
            root_version: 0,
            version: 0,
            delegated: BTreeMap::new(),
            files: BTreeMap::new(),
        };
        let signers = repo.root_keys.clone();
        repo.publish_root(&signers.iter().collect::<Vec<_>>());
        repo
    }

    /// The Root metadata provisioned in the vehicle.
    pub fn initial_root(&self) -> Vec<u8> {
        self.files["1.root.json"].clone()
    }

    pub fn root_signed(&self, version: u64) -> Value {
        let mut keys = serde_json::Map::new();
        for key in self.root_keys.iter().chain([
            &self.timestamp_key,
            &self.snapshot_key,
            &self.targets_key,
        ]) {
            keys.insert(key.id.clone(), key.public_json());
        }
        let ids = |keys: &[&Key]| keys.iter().map(|key| key.id.clone()).collect::<Vec<_>>();
        json!({
            "_type": "root",
            "spec_version": "1.0.0",
            "version": version,
            "expires": EXPIRES,
            "consistent_snapshot": false,
            "keys": keys,
            "roles": {
                "root": {"keyids": ids(&self.root_keys.iter().collect::<Vec<_>>()), "threshold": self.root_threshold},
                "timestamp": {"keyids": ids(&[&self.timestamp_key]), "threshold": 1},
                "snapshot": {"keyids": ids(&[&self.snapshot_key]), "threshold": 1},
                "targets": {"keyids": ids(&[&self.targets_key]), "threshold": 1}
            }
        })
    }

    /// Publishes the next Root version from the current keys, signed by `signers`.
    pub fn publish_root(&mut self, signers: &[&Key]) {
        self.root_version += 1;
        let signed = self.root_signed(self.root_version);
        self.files.insert(
            format!("{}.root.json", self.root_version),
            sign(&signed, signers),
        );
    }

    /// Publishes a delegated role's Targets metadata, listed by the next Snapshot.
    pub fn publish_delegated(
        &mut self,
        name: &str,
        version: u64,
        targets: Value,
        signers: &[&Key],
    ) {
        let signed = json!({
            "_type": "targets", "spec_version": "1.0.0", "version": version,
            "expires": EXPIRES, "targets": targets
        });
        self.files
            .insert(format!("{name}.json"), sign(&signed, signers));
        self.delegated.insert(name.to_owned(), version);
    }

    /// Publishes new Targets, Snapshot and Timestamp metadata.
    pub fn publish(&mut self, targets: Value) {
        self.publish_with(targets, |_| {});
    }

    /// Like `publish`, letting the test change the Targets `signed` part first.
    pub fn publish_with(&mut self, targets: Value, edit: impl FnOnce(&mut Value)) {
        self.version += 1;
        let mut signed = json!({
            "_type": "targets", "spec_version": "1.0.0", "version": self.version,
            "expires": EXPIRES, "targets": targets
        });
        edit(&mut signed);
        let bytes = sign(&signed, &[&self.targets_key]);
        self.files.insert("targets.json".to_owned(), bytes);
        self.publish_snapshot_and_timestamp(self.version, self.version);
    }

    /// Signs a Snapshot listing Targets version `targets_version` and every
    /// delegated role, then a Timestamp listing that Snapshot.
    pub fn publish_snapshot_and_timestamp(&mut self, snapshot_version: u64, targets_version: u64) {
        let mut meta = serde_json::Map::new();
        meta.insert(
            "targets.json".to_owned(),
            json!({"version": targets_version}),
        );
        for (name, version) in &self.delegated {
            meta.insert(format!("{name}.json"), json!({"version": version}));
        }
        let snapshot = json!({
            "_type": "snapshot", "spec_version": "1.0.0", "version": snapshot_version,
            "expires": EXPIRES, "meta": meta
        });
        let snapshot_bytes = sign(&snapshot, &[&self.snapshot_key]);
        self.publish_timestamp(snapshot_version, &snapshot_bytes, snapshot_version);
        self.files
            .insert("snapshot.json".to_owned(), snapshot_bytes);
    }

    /// Signs a Timestamp at `version` listing `snapshot` as Snapshot version
    /// `snapshot_version`.
    pub fn publish_timestamp(&mut self, version: u64, snapshot: &[u8], snapshot_version: u64) {
        let timestamp = json!({
            "_type": "timestamp", "spec_version": "1.0.0", "version": version,
            "expires": EXPIRES,
            "meta": {"snapshot.json": {
                "version": snapshot_version,
                "length": snapshot.len(),
                "hashes": {"sha256": hex(&Sha256::digest(snapshot))}
            }}
        });
        let bytes = sign(&timestamp, &[&self.timestamp_key]);
        self.files.insert("timestamp.json".to_owned(), bytes);
    }

    pub fn file(&self, name: &str) -> Vec<u8> {
        self.files[name].clone()
    }

    pub fn put(&mut self, name: &str, bytes: Vec<u8>) {
        self.files.insert(name.to_owned(), bytes);
    }

    /// Re-signs file `name` with `key` after `edit` changes its `signed` part.
    pub fn resign(&mut self, name: &str, key: &Key, edit: impl FnOnce(&mut Value)) {
        let mut signed = self.signed_part(name);
        edit(&mut signed);
        self.put(name, sign(&signed, &[key]));
    }

    pub fn signed_part(&self, name: &str) -> Value {
        let file: Value = serde_json::from_slice(&self.files[name]).unwrap();
        file["signed"].clone()
    }
}

/// Serves both repositories from memory and records every request.
pub struct Server {
    pub director: Repo,
    pub image: Repo,
    pub requests: Vec<String>,
}

impl Fetcher for Server {
    fn fetch(
        &mut self,
        repository: RepositoryKind,
        file: &MetadataFile,
        _max_bytes: usize,
    ) -> Result<Vec<u8>, FetchError> {
        let name = file.file_name();
        self.requests.push(format!("{repository} {name}"));
        let repo = match repository {
            RepositoryKind::Director => &self.director,
            RepositoryKind::Image => &self.image,
        };
        repo.files.get(&name).cloned().ok_or(FetchError::NotFound)
    }
}

pub fn vehicle() -> Vehicle {
    let mut vehicle = Vehicle::new(VIN);
    vehicle.add_ecu(ecu(DASH_ECU), hardware(DASH_HW), None);
    vehicle.add_ecu(ecu(BRAKE_ECU), hardware(BRAKE_HW), None);
    vehicle
}

pub fn ecu(serial: &str) -> EcuSerial {
    EcuSerial::new(serial).unwrap()
}

pub fn hardware(id: &str) -> HardwareId {
    HardwareId::new(id).unwrap()
}

/// A fresh client trusting the Root files `server` publishes as version 1.
pub fn client_for(server: &Server) -> Client {
    Client::new(
        &server.director.initial_root(),
        &server.image.initial_root(),
        vehicle(),
    )
    .unwrap()
}

/// The everyday case: the Image repository holds dashboard v2, and the
/// Director assigns it to the dashboard ECU.
pub fn scenario() -> (Server, Client) {
    let mut image = Repo::new(10);
    image.publish(json!({"dashboard-v2.img": image_target(DASH_V2, DASH_HW, 2)}));
    let mut director = Repo::new(20);
    director.publish(json!({"dashboard-v2.img": director_target(DASH_V2, DASH_ECU, DASH_HW, 2)}));
    let client = Client::new(&director.initial_root(), &image.initial_root(), vehicle()).unwrap();
    let server = Server {
        director,
        image,
        requests: Vec::new(),
    };
    (server, client)
}
