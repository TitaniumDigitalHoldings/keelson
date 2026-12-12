//! Reading signed metadata files.
//!
//! Each file is parsed into a JSON value, its `signed` part re-encoded in
//! canonical form for signature checks, and every field read by hand with
//! its type and range checked (DECISIONS D5). Unknown fields are ignored;
//! they are still covered by the signature.

use std::collections::{BTreeMap, BTreeSet};

use serde_json::{Map, Value};

use crate::canonical;
use crate::encoding;
use crate::error::Error;
use crate::hash::{HashAlgorithm, Hashes};
use crate::ids::{EcuSerial, HardwareId};
use crate::keys::{KeyMap, PublicKey, RoleKeys, SignatureEntry};
use crate::time::UtcTime;

type Object = Map<String, Value>;

const TOP_LEVEL_ROLES: [&str; 4] = ["root", "timestamp", "snapshot", "targets"];

/// A metadata file split into the signed bytes and the signatures over them.
#[derive(Debug, Clone)]
pub(crate) struct Envelope {
    pub(crate) signed: Object,
    pub(crate) canonical: Vec<u8>,
    pub(crate) signatures: Vec<SignatureEntry>,
}

impl Envelope {
    pub(crate) fn parse(bytes: &[u8], file: &str) -> Result<Self, Error> {
        let value: Value = serde_json::from_slice(bytes)
            .map_err(|error| malformed(file, format!("is not JSON ({error})")))?;
        let Value::Object(mut top) = value else {
            return Err(malformed(file, "is not a JSON object"));
        };
        let signatures = array(&top, "signatures", file)?
            .iter()
            .map(|entry| {
                let entry = as_object(entry, "a signature", file)?;
                Ok(SignatureEntry {
                    keyid: string(entry, "keyid", file)?.to_owned(),
                    sig: string(entry, "sig", file)?.to_owned(),
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let signed_value = top
            .remove("signed")
            .ok_or_else(|| malformed(file, "has no `signed` field"))?;
        let canonical = canonical::encode(&signed_value)
            .map_err(|_| malformed(file, "contains a non-integer number"))?;
        let Value::Object(signed) = signed_value else {
            return Err(malformed(
                file,
                "has a `signed` field that is not an object",
            ));
        };
        Ok(Self {
            signed,
            canonical,
            signatures,
        })
    }
}

/// Fields every role's metadata carries (Uptane 5.2.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Common {
    pub(crate) version: u64,
    pub(crate) expires: UtcTime,
}

impl Common {
    fn parse(signed: &Object, role: &str, file: &str) -> Result<Self, Error> {
        let kind = string(signed, "_type", file)?;
        // The TUF specification writes "targets", aktualizr "Targets".
        if kind != role && kind != capitalized(role) {
            return Err(malformed(
                file,
                format!("is {kind} metadata, expected {role}"),
            ));
        }
        let version = number(signed, "version", file)?;
        if version == 0 {
            return Err(malformed(file, "has version 0; versions start at 1"));
        }
        let expires_text = string(signed, "expires", file)?;
        let expires = UtcTime::parse(expires_text).ok_or_else(|| {
            malformed(file, format!("has an invalid expiry time {expires_text:?}"))
        })?;
        Ok(Self { version, expires })
    }
}

/// Root metadata (Uptane 5.2.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Root {
    pub(crate) common: Common,
    pub(crate) keys: KeyMap,
    pub(crate) root: RoleKeys,
    pub(crate) timestamp: RoleKeys,
    pub(crate) snapshot: RoleKeys,
    pub(crate) targets: RoleKeys,
}

impl Root {
    pub(crate) fn parse(envelope: &Envelope, file: &str) -> Result<Self, Error> {
        let signed = &envelope.signed;
        let common = Common::parse(signed, "root", file)?;
        let keys = key_map(object(signed, "keys", file)?, file)?;
        let roles = object(signed, "roles", file)?;
        let role = |name: &str| role_keys(object(roles, name, file)?, &keys, name, file);
        Ok(Self {
            common,
            root: role("root")?,
            timestamp: role("timestamp")?,
            snapshot: role("snapshot")?,
            targets: role("targets")?,
            keys,
        })
    }
}

/// What a Timestamp or Snapshot says about another metadata file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct MetaFile {
    pub(crate) version: u64,
    pub(crate) length: Option<u64>,
    pub(crate) hashes: Option<Hashes>,
}

impl MetaFile {
    fn parse(value: &Value, name: &str, file: &str) -> Result<Self, Error> {
        let entry = as_object(value, name, file)?;
        let version = number(entry, "version", file)?;
        let length = entry
            .get("length")
            .map(|_| number(entry, "length", file))
            .transpose()?;
        let hashes = entry
            .get("hashes")
            .map(|value| hashes(value, file))
            .transpose()?;
        Ok(Self {
            version,
            length,
            hashes,
        })
    }

    /// Whether `bytes` have the length and hashes listed here, if any are listed.
    pub(crate) fn describes(&self, bytes: &[u8]) -> bool {
        let length_ok = self
            .length
            .is_none_or(|length| u64::try_from(bytes.len()).is_ok_and(|len| len == length));
        let hashes_ok = self
            .hashes
            .as_ref()
            .is_none_or(|hashes| hashes.mismatch(bytes).is_none());
        length_ok && hashes_ok
    }
}

/// Timestamp metadata (Uptane 5.2.5).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Timestamp {
    pub(crate) common: Common,
    pub(crate) snapshot: MetaFile,
}

impl Timestamp {
    pub(crate) fn parse(envelope: &Envelope, file: &str) -> Result<Self, Error> {
        let signed = &envelope.signed;
        let common = Common::parse(signed, "timestamp", file)?;
        let meta = object(signed, "meta", file)?;
        let snapshot = meta
            .get("snapshot.json")
            .ok_or_else(|| malformed(file, "does not list snapshot.json"))?;
        let snapshot = MetaFile::parse(snapshot, "snapshot.json", file)?;
        // 5.2.5: the Timestamp SHALL carry the Snapshot's hashes, and
        // 5.4.4.5 checks them. Without them a different Snapshot of the same
        // version would pass (mix-and-match).
        if snapshot.hashes.is_none() {
            return Err(malformed(file, "lists snapshot.json without its hashes"));
        }
        Ok(Self { common, snapshot })
    }
}

/// Snapshot metadata (Uptane 5.2.4): the version of every Targets file.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Snapshot {
    pub(crate) common: Common,
    pub(crate) meta: BTreeMap<String, MetaFile>,
}

impl Snapshot {
    pub(crate) fn parse(envelope: &Envelope, file: &str) -> Result<Self, Error> {
        let signed = &envelope.signed;
        let common = Common::parse(signed, "snapshot", file)?;
        let meta = object(signed, "meta", file)?
            .iter()
            .map(|(name, value)| Ok((name.clone(), MetaFile::parse(value, name, file)?)))
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        if !meta.contains_key("targets.json") {
            return Err(malformed(file, "does not list targets.json"));
        }
        Ok(Self { common, meta })
    }
}

/// Targets metadata (Uptane 5.2.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Targets {
    pub(crate) common: Common,
    pub(crate) targets: BTreeMap<String, Target>,
    pub(crate) delegations: Option<Delegations>,
    pub(crate) vehicle_id: Option<String>,
}

impl Targets {
    pub(crate) fn parse(envelope: &Envelope, file: &str) -> Result<Self, Error> {
        let signed = &envelope.signed;
        let common = Common::parse(signed, "targets", file)?;
        let targets = object(signed, "targets", file)?
            .iter()
            .map(|(name, value)| {
                if name.is_empty() {
                    return Err(malformed(file, "lists a target with an empty name"));
                }
                Ok((name.clone(), Target::parse(value, name, file)?))
            })
            .collect::<Result<BTreeMap<_, _>, Error>>()?;
        let delegations = signed
            .get("delegations")
            .map(|value| Delegations::parse(value, file))
            .transpose()?;
        let vehicle_id = match signed.get("custom") {
            Some(custom) => optional_string(
                as_object(custom, "custom", file)?,
                "vehicleIdentifier",
                file,
            )?,
            None => None,
        };
        Ok(Self {
            common,
            targets,
            delegations,
            vehicle_id,
        })
    }
}

/// One image as a Targets file describes it (Uptane 5.2.3.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Target {
    pub(crate) length: u64,
    pub(crate) hashes: Hashes,
    /// Director only: the ECUs to install this image on, with their hardware.
    pub(crate) ecus: BTreeMap<EcuSerial, HardwareId>,
    /// Image repository: the hardware this image is built for.
    pub(crate) hardware_ids: BTreeSet<HardwareId>,
    /// Missing means 0 (DECISIONS D8).
    pub(crate) release_counter: u64,
}

impl Target {
    fn parse(value: &Value, name: &str, file: &str) -> Result<Self, Error> {
        let target = as_object(value, name, file)?;
        let length = number(target, "length", file)?;
        let hashes = hashes(field(target, "hashes", file)?, file)?;
        let mut parsed = Self {
            length,
            hashes,
            ecus: BTreeMap::new(),
            hardware_ids: BTreeSet::new(),
            release_counter: 0,
        };
        let Some(custom) = target.get("custom") else {
            return Ok(parsed);
        };
        let custom = as_object(custom, "custom", file)?;
        if let Some(ecus) = custom.get("ecuIdentifiers") {
            for (serial, entry) in as_object(ecus, "ecuIdentifiers", file)? {
                let serial = EcuSerial::new(serial)
                    .ok_or_else(|| malformed(file, "names an empty ECU identifier"))?;
                let hardware = string(as_object(entry, "an ECU entry", file)?, "hardwareId", file)?;
                parsed.ecus.insert(serial, hardware_id(hardware, file)?);
            }
        }
        if let Some(ids) = custom.get("hardwareIds") {
            parsed.hardware_ids = hardware_ids(ids, file)?;
        }
        if custom.contains_key("releaseCounter") {
            parsed.release_counter = number(custom, "releaseCounter", file)?;
        }
        Ok(parsed)
    }
}

/// The delegations section of Image repository Targets metadata (Uptane 5.2.3.2).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct Delegations {
    pub(crate) keys: KeyMap,
    pub(crate) roles: Vec<DelegatedRole>,
}

impl Delegations {
    fn parse(value: &Value, file: &str) -> Result<Self, Error> {
        let delegations = as_object(value, "delegations", file)?;
        let keys = key_map(object(delegations, "keys", file)?, file)?;
        let mut names = BTreeSet::new();
        let roles = array(delegations, "roles", file)?
            .iter()
            .map(|role| {
                let role = DelegatedRole::parse(role, &keys, file)?;
                if names.insert(role.name.clone()) {
                    Ok(role)
                } else {
                    Err(malformed(file, format!("delegates to {} twice", role.name)))
                }
            })
            .collect::<Result<Vec<_>, Error>>()?;
        Ok(Self { keys, roles })
    }
}

/// One delegation: which role may sign which images.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct DelegatedRole {
    pub(crate) name: String,
    pub(crate) keys: RoleKeys,
    pub(crate) paths: Vec<String>,
    /// `None` means the delegation covers every hardware identifier.
    pub(crate) hardware_ids: Option<BTreeSet<HardwareId>>,
    pub(crate) terminating: bool,
}

impl DelegatedRole {
    fn parse(value: &Value, keys: &KeyMap, file: &str) -> Result<Self, Error> {
        let role = as_object(value, "a delegated role", file)?;
        if role.contains_key("names") || role.contains_key("min_roles_in_agreement") {
            return Err(unsupported(file, "multi-role delegations"));
        }
        if role.contains_key("path_hash_prefixes") {
            return Err(unsupported(file, "hashed bin delegations"));
        }
        let name = string(role, "name", file)?;
        // The name becomes a file name on a server, a USB stick or a dealer
        // tool, so only plain characters are allowed, and no name that a
        // case-insensitive file system would confuse with a top-level role.
        let unsafe_name = name.is_empty()
            || name.starts_with('.')
            || !name
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || matches!(c, '.' | '_' | '-'))
            || TOP_LEVEL_ROLES
                .iter()
                .any(|top| top.eq_ignore_ascii_case(name));
        if unsafe_name {
            return Err(malformed(
                file,
                format!("delegates to an invalid role name {name:?}"),
            ));
        }
        let paths = array(role, "paths", file)?
            .iter()
            .map(|path| {
                path.as_str().map(str::to_owned).ok_or_else(|| {
                    malformed(file, format!("role {name} has a path that is not text"))
                })
            })
            .collect::<Result<Vec<_>, Error>>()?;
        let terminating = match role.get("terminating") {
            None => false,
            Some(value) => value.as_bool().ok_or_else(|| {
                malformed(file, format!("role {name} has a non-boolean `terminating`"))
            })?,
        };
        let hardware_ids = role
            .get("hardwareIds")
            .map(|ids| hardware_ids(ids, file))
            .transpose()?;
        Ok(Self {
            keys: role_keys(role, keys, name, file)?,
            name: name.to_owned(),
            paths,
            hardware_ids,
            terminating,
        })
    }
}

fn key_map(keys: &Object, file: &str) -> Result<KeyMap, Error> {
    keys.iter()
        .map(|(keyid, key)| Ok((keyid.clone(), public_key(key, keyid, file)?)))
        .collect()
}

fn public_key(value: &Value, keyid: &str, file: &str) -> Result<PublicKey, Error> {
    let key = as_object(value, "a key", file)?;
    // aktualizr writes "ED25519", the TUF specification "ed25519".
    if !string(key, "keytype", file)?.eq_ignore_ascii_case("ed25519") {
        return Ok(PublicKey::Unsupported);
    }
    if key
        .get("scheme")
        .is_some_and(|scheme| scheme.as_str() != Some("ed25519"))
    {
        return Ok(PublicKey::Unsupported);
    }
    let public = string(object(key, "keyval", file)?, "public", file)?;
    encoding::decode_hex(public)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .map(PublicKey::Ed25519)
        .ok_or_else(|| {
            malformed(
                file,
                format!("key {keyid} is not a 32-byte hex Ed25519 key"),
            )
        })
}

fn role_keys(role: &Object, keys: &KeyMap, name: &str, file: &str) -> Result<RoleKeys, Error> {
    let keyids = array(role, "keyids", file)?
        .iter()
        .map(|keyid| {
            let keyid = keyid.as_str().ok_or_else(|| {
                malformed(file, format!("role {name} lists a key ID that is not text"))
            })?;
            if keys.contains_key(keyid) {
                Ok(keyid.to_owned())
            } else {
                Err(malformed(
                    file,
                    format!("role {name} lists unknown key {keyid}"),
                ))
            }
        })
        .collect::<Result<BTreeSet<_>, Error>>()?;
    let threshold = number(role, "threshold", file)?;
    if threshold == 0 {
        return Err(malformed(file, format!("role {name} has threshold 0")));
    }
    Ok(RoleKeys { keyids, threshold })
}

fn hashes(value: &Value, file: &str) -> Result<Hashes, Error> {
    let digests = as_object(value, "hashes", file)?
        .iter()
        .map(|(name, digest)| {
            let algorithm = HashAlgorithm::from_name(name)
                .ok_or_else(|| unsupported(file, format!("the {name} hash algorithm")))?;
            let digest = digest
                .as_str()
                .and_then(encoding::decode_hex)
                .ok_or_else(|| malformed(file, format!("has a {name} hash that is not hex")))?;
            Ok((algorithm, digest))
        })
        .collect::<Result<Vec<_>, Error>>()?;
    Hashes::new(digests).ok_or_else(|| malformed(file, "has an empty or wrong-length hash list"))
}

fn hardware_ids(value: &Value, file: &str) -> Result<BTreeSet<HardwareId>, Error> {
    value
        .as_array()
        .ok_or_else(|| malformed(file, "has `hardwareIds` that is not a list"))?
        .iter()
        .map(|id| {
            let id = id
                .as_str()
                .ok_or_else(|| malformed(file, "has a hardware ID that is not text"))?;
            hardware_id(id, file)
        })
        .collect()
}

fn hardware_id(text: &str, file: &str) -> Result<HardwareId, Error> {
    HardwareId::new(text).ok_or_else(|| malformed(file, "names an empty hardware ID"))
}

fn field<'a>(object: &'a Object, key: &str, file: &str) -> Result<&'a Value, Error> {
    object
        .get(key)
        .ok_or_else(|| malformed(file, format!("has no `{key}` field")))
}

fn as_object<'a>(value: &'a Value, what: &str, file: &str) -> Result<&'a Object, Error> {
    value
        .as_object()
        .ok_or_else(|| malformed(file, format!("has {what} that is not an object")))
}

fn object<'a>(object: &'a Object, key: &str, file: &str) -> Result<&'a Object, Error> {
    as_object(field(object, key, file)?, &format!("`{key}`"), file)
}

fn array<'a>(object: &'a Object, key: &str, file: &str) -> Result<&'a Vec<Value>, Error> {
    field(object, key, file)?
        .as_array()
        .ok_or_else(|| malformed(file, format!("has `{key}` that is not a list")))
}

fn string<'a>(object: &'a Object, key: &str, file: &str) -> Result<&'a str, Error> {
    field(object, key, file)?
        .as_str()
        .ok_or_else(|| malformed(file, format!("has `{key}` that is not text")))
}

fn optional_string(object: &Object, key: &str, file: &str) -> Result<Option<String>, Error> {
    object
        .get(key)
        .map(|value| {
            value
                .as_str()
                .map(str::to_owned)
                .ok_or_else(|| malformed(file, format!("has `{key}` that is not text")))
        })
        .transpose()
}

fn number(object: &Object, key: &str, file: &str) -> Result<u64, Error> {
    field(object, key, file)?
        .as_u64()
        .ok_or_else(|| malformed(file, format!("has `{key}` that is not a whole number")))
}

fn capitalized(word: &str) -> String {
    let mut chars = word.chars();
    chars
        .next()
        .map(|first| format!("{}{}", first.to_ascii_uppercase(), chars.as_str()))
        .unwrap_or_default()
}

fn malformed(file: &str, reason: impl Into<String>) -> Error {
    Error::Malformed {
        file: file.to_owned(),
        reason: reason.into(),
    }
}

fn unsupported(file: &str, feature: impl Into<String>) -> Error {
    Error::Unsupported {
        file: file.to_owned(),
        feature: feature.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::{Envelope, Root, Snapshot, Targets, Timestamp};
    use crate::error::Error;
    use serde_json::{json, Value};

    const KEY: &str = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a";

    fn envelope(signed: Value) -> Envelope {
        let file = json!({"signatures": [], "signed": signed});
        Envelope::parse(file.to_string().as_bytes(), "test.json").unwrap()
    }

    fn root(mutate: impl FnOnce(&mut Value)) -> Result<Root, Error> {
        let role = json!({"keyids": ["k1"], "threshold": 1});
        let mut signed = json!({
            "_type": "root", "version": 1, "expires": "2030-01-01T00:00:00Z",
            "keys": {"k1": {"keytype": "ed25519", "scheme": "ed25519", "keyval": {"public": KEY}}},
            "roles": {"root": role, "timestamp": role, "snapshot": role, "targets": role}
        });
        mutate(&mut signed);
        Root::parse(&envelope(signed), "test.json")
    }

    fn is_malformed(result: Result<impl std::fmt::Debug, Error>) -> bool {
        matches!(result, Err(Error::Malformed { .. }))
    }

    #[test]
    fn parses_a_root() {
        let parsed = root(|_| {}).unwrap();
        assert_eq!(parsed.common.version, 1);
        assert_eq!(parsed.targets.threshold, 1);
        assert_eq!(parsed.keys.len(), 1);
    }

    #[test]
    fn accepts_only_the_two_known_type_spellings() {
        assert!(root(|r| r["_type"] = json!("Root")).is_ok());
        assert!(is_malformed(root(|r| r["_type"] = json!("ROOT"))));
        assert!(is_malformed(root(|r| r["_type"] = json!("rOOT"))));
    }

    #[test]
    fn accepts_aktualizr_spelling() {
        let parsed = root(|r| {
            r["_type"] = json!("Root");
            r["keys"]["k1"] = json!({"keytype": "ED25519", "keyval": {"public": KEY}});
        });
        assert!(parsed.is_ok());
    }

    #[test]
    fn rejects_bad_roots() {
        assert!(is_malformed(root(|r| r["version"] = json!(0))));
        assert!(is_malformed(root(|r| r["version"] = json!(-1))));
        assert!(is_malformed(root(|r| r["version"] = json!("1"))));
        assert!(is_malformed(root(|r| r["expires"] = json!("2030-01-01"))));
        assert!(is_malformed(root(|r| r["_type"] = json!("targets"))));
        assert!(is_malformed(root(
            |r| r["roles"]["targets"]["threshold"] = json!(0)
        )));
        assert!(is_malformed(root(
            |r| r["roles"]["root"]["keyids"] = json!(["k9"])
        )));
        assert!(is_malformed(root(|r| {
            r["roles"].as_object_mut().unwrap().remove("snapshot");
        })));
        assert!(is_malformed(root(
            |r| r["keys"]["k1"]["keyval"]["public"] = json!("abcd")
        )));
    }

    #[test]
    fn rejects_floats_in_signed_data() {
        let file = json!({"signatures": [], "signed": {"version": 1.5}});
        let result = Envelope::parse(file.to_string().as_bytes(), "test.json");
        assert!(is_malformed(result));
    }

    #[test]
    fn rejects_files_that_are_not_metadata() {
        for text in [
            "",
            "[]",
            "{}",
            r#"{"signed": {}}"#,
            r#"{"signatures": {}, "signed": {}}"#,
        ] {
            assert!(
                is_malformed(Envelope::parse(text.as_bytes(), "test.json")),
                "{text}"
            );
        }
    }

    #[test]
    fn timestamp_must_carry_snapshot_hashes() {
        let signed = json!({"_type": "timestamp", "version": 1, "expires": "2030-01-01T00:00:00Z",
                            "meta": {"snapshot.json": {"version": 1}}});
        assert!(is_malformed(Timestamp::parse(
            &envelope(signed),
            "test.json"
        )));
    }

    #[test]
    fn timestamp_must_list_snapshot() {
        let signed = json!({"_type": "timestamp", "version": 1, "expires": "2030-01-01T00:00:00Z",
                            "meta": {"other.json": {"version": 1}}});
        assert!(is_malformed(Timestamp::parse(
            &envelope(signed),
            "test.json"
        )));
    }

    #[test]
    fn snapshot_must_list_targets() {
        let signed = json!({"_type": "snapshot", "version": 1, "expires": "2030-01-01T00:00:00Z",
                            "meta": {}});
        assert!(is_malformed(Snapshot::parse(
            &envelope(signed),
            "test.json"
        )));
    }

    fn targets(target: Value) -> Result<Targets, Error> {
        let signed = json!({"_type": "targets", "version": 1, "expires": "2030-01-01T00:00:00Z",
                            "targets": {"app.img": target}});
        Targets::parse(&envelope(signed), "test.json")
    }

    #[test]
    fn reads_uptane_custom_fields() {
        let parsed = targets(json!({
            "length": 4, "hashes": {"sha256": "00".repeat(32)},
            "custom": {"ecuIdentifiers": {"ecu-1": {"hardwareId": "hw-a"}},
                       "hardwareIds": ["hw-a", "hw-b"], "releaseCounter": 7}
        }))
        .unwrap();
        let target = &parsed.targets["app.img"];
        assert_eq!(target.length, 4);
        assert_eq!(target.release_counter, 7);
        assert_eq!(target.ecus.len(), 1);
        assert_eq!(target.hardware_ids.len(), 2);
    }

    #[test]
    fn refuses_unknown_hash_algorithms() {
        let result = targets(json!({"length": 4, "hashes": {"sha1": "00".repeat(20)}}));
        assert!(matches!(result, Err(Error::Unsupported { .. })));
    }

    #[test]
    fn refuses_unsupported_and_unsafe_delegations() {
        let with_role = |role: Value| {
            let signed = json!({"_type": "targets", "version": 1, "expires": "2030-01-01T00:00:00Z",
                                "targets": {}, "delegations": {"keys": {}, "roles": [role]}});
            Targets::parse(&envelope(signed), "test.json")
        };
        let multi = with_role(json!({"names": ["a", "b"], "min_roles_in_agreement": 2}));
        assert!(matches!(multi, Err(Error::Unsupported { .. })));
        let hashed = with_role(json!({"name": "bins", "keyids": [], "threshold": 1,
                                       "path_hash_prefixes": ["00"]}));
        assert!(matches!(hashed, Err(Error::Unsupported { .. })));
        for name in [
            "../escape",
            "a/b",
            r"a\b",
            ".hidden",
            "targets",
            "Targets",
            "",
            "a b",
            "a%2fb",
            "c:x",
            "nul\0",
        ] {
            let role =
                with_role(json!({"name": name, "keyids": [], "threshold": 1, "paths": ["*"]}));
            assert!(is_malformed(role), "{name}");
        }
        let fine = with_role(
            json!({"name": "supplier-1.qa_b", "keyids": [], "threshold": 1,
                                    "paths": ["*"]}),
        );
        assert!(fine.is_ok());
    }
}
