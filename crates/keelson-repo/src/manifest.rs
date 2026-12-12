//! The Director's side of version manifests (Uptane 2.1.0 section 5.4.2.1):
//! checks the vehicle version manifest a Keelson vehicle sends and reads what
//! each ECU reports. `keelson-repo check-manifest` uses it in the demo, and
//! the updater's tests use it to check what the vehicle signs (DECISIONS D30).

use std::collections::BTreeMap;
use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use serde_json::{Map, Value};
use uptane_core::{canonical_json, decode_base64, decode_hex};

/// What one ECU reported, after its signature was checked.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcuReport {
    /// The ECU's serial.
    pub ecu: String,
    /// The image it runs.
    pub installed: String,
    /// That image's length in bytes.
    pub length: u64,
    /// That image's SHA-256 hash in hex.
    pub sha256: String,
    /// The attack the ECU last refused, or empty.
    pub attacks_detected: String,
    /// The report's counter, higher than any earlier report's.
    pub counter: u64,
}

/// Why a vehicle version manifest was refused.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ManifestError {
    /// The document is not a signed vehicle version manifest.
    Malformed(String),
    /// No key is registered for this ECU.
    UnknownEcu(String),
    /// No signature by the registered key verifies; names the document.
    BadSignature(String),
    /// The manifest is for another vehicle.
    WrongVehicle {
        /// The VIN the Director expected.
        expected: String,
        /// The VIN the manifest names.
        received: String,
    },
    /// A report's counter is not above the last one accepted from its ECU.
    Replayed {
        /// The ECU.
        ecu: String,
        /// The report's counter.
        counter: u64,
        /// The last counter accepted from that ECU.
        last: u64,
    },
}

impl fmt::Display for ManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed(reason) => write!(f, "malformed manifest: {reason}"),
            Self::UnknownEcu(ecu) => write!(f, "no key is registered for ECU {ecu}"),
            Self::BadSignature(document) => {
                write!(f, "{document} is not signed by its registered key")
            }
            Self::WrongVehicle { expected, received } => {
                write!(f, "the manifest is for vehicle {received}, not {expected}")
            }
            Self::Replayed { ecu, counter, last } => write!(
                f,
                "ECU {ecu}'s report {counter} is not newer than report {last} (replayed)"
            ),
        }
    }
}

impl std::error::Error for ManifestError {}

/// Checks a vehicle version manifest: signed with the Primary's registered
/// key, for vehicle `vin`, and every ECU version report in it signed with
/// that ECU's registered key, naming that ECU, and counted above the last
/// report accepted from it. `keys` maps ECU serials to their public keys in
/// hex; `last` maps them to the last counter accepted, if any.
///
/// # Errors
///
/// [`ManifestError`] for the first check that fails.
pub fn check_vehicle_manifest(
    bytes: &[u8],
    vin: &str,
    keys: &BTreeMap<String, String>,
    last: &BTreeMap<String, u64>,
) -> Result<Vec<EcuReport>, ManifestError> {
    let document: Value =
        serde_json::from_slice(bytes).map_err(|_| malformed("the manifest is not JSON"))?;
    let primary = document
        .get("signed")
        .and_then(|signed| signed.get("primary_ecu_serial"))
        .and_then(Value::as_str)
        .ok_or_else(|| malformed("the manifest names no primary ECU"))?;
    let primary_key = keys
        .get(primary)
        .ok_or_else(|| ManifestError::UnknownEcu(primary.to_owned()))?;
    let signed = signed_by(&document, primary_key, "the vehicle manifest")?;
    let received = text(signed, "vin")?;
    if received != vin {
        return Err(ManifestError::WrongVehicle {
            expected: vin.to_owned(),
            received: received.to_owned(),
        });
    }
    let reports = signed
        .get("ecu_version_manifests")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("the manifest has no ECU version reports"))?;
    reports
        .iter()
        .map(|(ecu, report)| {
            let key = keys
                .get(ecu)
                .ok_or_else(|| ManifestError::UnknownEcu(ecu.clone()))?;
            let report = signed_by(report, key, &format!("ECU {ecu}'s report"))?;
            check_report(ecu, report, last.get(ecu).copied())
        })
        .collect()
}

fn check_report(
    ecu: &str,
    report: &Map<String, Value>,
    last: Option<u64>,
) -> Result<EcuReport, ManifestError> {
    if text(report, "ecu_serial")? != ecu {
        return Err(malformed(format!(
            "the report filed under {ecu} names another ECU"
        )));
    }
    let image = report
        .get("installed_image")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("a report names no installed image"))?;
    let fileinfo = image
        .get("fileinfo")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed("an installed image has no fileinfo"))?;
    let counter: u64 = text(report, "report_counter")?
        .parse()
        .map_err(|_| malformed("a report counter is not a number"))?;
    if let Some(last) = last.filter(|&last| counter <= last) {
        return Err(ManifestError::Replayed {
            ecu: ecu.to_owned(),
            counter,
            last,
        });
    }
    Ok(EcuReport {
        ecu: ecu.to_owned(),
        installed: text(image, "filepath")?.to_owned(),
        length: fileinfo
            .get("length")
            .and_then(Value::as_u64)
            .ok_or_else(|| malformed("an installed image has no length"))?,
        sha256: fileinfo
            .get("hashes")
            .and_then(|hashes| hashes.get("sha256"))
            .and_then(Value::as_str)
            .ok_or_else(|| malformed("an installed image has no SHA-256 hash"))?
            .to_owned(),
        attacks_detected: text(report, "attacks_detected")?.to_owned(),
        counter,
    })
}

/// The `signed` part of `document`, if one of its signatures is by the
/// Ed25519 key `key_hex` and verifies over the canonical form of that part.
fn signed_by<'a>(
    document: &'a Value,
    key_hex: &str,
    name: &str,
) -> Result<&'a Map<String, Value>, ManifestError> {
    let signed = document
        .get("signed")
        .and_then(Value::as_object)
        .ok_or_else(|| malformed(format!("{name} has no signed part")))?;
    let key = decode_hex(key_hex)
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| VerifyingKey::from_bytes(&bytes).ok())
        .ok_or_else(|| {
            malformed(format!(
                "the key registered for {name} is not an Ed25519 key"
            ))
        })?;
    let message = canonical_json(&Value::Object(signed.clone()))
        .map_err(|_| malformed(format!("{name} holds a floating point number")))?;
    let verified = document
        .get("signatures")
        .and_then(Value::as_array)
        .is_some_and(|signatures| {
            signatures.iter().any(|signature| {
                let field = |name: &str| signature.get(name).and_then(Value::as_str);
                field("keyid") == Some(key_hex)
                    && field("method") == Some("ed25519")
                    && field("sig")
                        .and_then(decode_base64)
                        .and_then(|bytes| <[u8; 64]>::try_from(bytes).ok())
                        .is_some_and(|bytes| {
                            key.verify_strict(&message, &Signature::from_bytes(&bytes))
                                .is_ok()
                        })
            })
        });
    if verified {
        Ok(signed)
    } else {
        Err(ManifestError::BadSignature(name.to_owned()))
    }
}

fn text<'a>(object: &'a Map<String, Value>, name: &str) -> Result<&'a str, ManifestError> {
    object
        .get(name)
        .and_then(Value::as_str)
        .ok_or_else(|| malformed(format!("\"{name}\" is missing or not a string")))
}

fn malformed(reason: impl Into<String>) -> ManifestError {
    ManifestError::Malformed(reason.into())
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use ed25519_dalek::{Signer, SigningKey};
    use serde_json::{json, Value};
    use uptane_core::{canonical_json, encode_base64};

    use super::{check_vehicle_manifest, EcuReport, ManifestError};
    use crate::{hex, Key};

    const VIN: &str = "VIN-1";

    fn signed(key: &Key, signed: Value) -> Value {
        let signature = SigningKey::from_bytes(&key.seed()).sign(&canonical_json(&signed).unwrap());
        json!({
            "signatures": [{"keyid": key.id(), "method": "ed25519", "sig": encode_base64(&signature.to_bytes())}],
            "signed": signed,
        })
    }

    fn report(counter: &str, attacks: &str) -> Value {
        json!({
            "ecu_serial": "dash-01",
            "installed_image": {"filepath": "dashboard-v2.img", "fileinfo": {"hashes": {"sha256": "ab"}, "length": 13}},
            "attacks_detected": attacks,
            "report_counter": counter,
        })
    }

    fn manifest(key: &Key, report: Value) -> Vec<u8> {
        signed(
            key,
            json!({"vin": VIN, "primary_ecu_serial": "dash-01", "ecu_version_manifests": {"dash-01": report}}),
        )
        .to_string()
        .into_bytes()
    }

    fn registered(key: &Key) -> BTreeMap<String, String> {
        BTreeMap::from([("dash-01".to_owned(), key.id())])
    }

    #[test]
    fn reads_a_manifest_signed_with_the_registered_keys() {
        let key = Key::from_seed([1; 32]);
        let bytes = manifest(&key, signed(&key, report("7", "rollback attack: replay")));
        assert_eq!(
            check_vehicle_manifest(&bytes, VIN, &registered(&key), &BTreeMap::new()),
            Ok(vec![EcuReport {
                ecu: "dash-01".to_owned(),
                installed: "dashboard-v2.img".to_owned(),
                length: 13,
                sha256: "ab".to_owned(),
                attacks_detected: "rollback attack: replay".to_owned(),
                counter: 7,
            }])
        );
    }

    #[test]
    fn refuses_a_key_the_director_never_registered() {
        let key = Key::from_seed([1; 32]);
        let bytes = manifest(&key, signed(&key, report("7", "")));
        let other = registered(&Key::from_seed([2; 32]));
        assert_eq!(
            check_vehicle_manifest(&bytes, VIN, &other, &BTreeMap::new()),
            Err(ManifestError::BadSignature(
                "the vehicle manifest".to_owned()
            ))
        );
    }

    #[test]
    fn refuses_a_report_changed_after_the_ecu_signed_it() {
        let key = Key::from_seed([1; 32]);
        let mut ecu_report = signed(&key, report("7", "rollback attack: replay"));
        ecu_report["signed"]["attacks_detected"] = json!("");
        // Even with the vehicle signature made afresh, the ECU's own fails.
        let bytes = manifest(&key, ecu_report);
        assert_eq!(
            check_vehicle_manifest(&bytes, VIN, &registered(&key), &BTreeMap::new()),
            Err(ManifestError::BadSignature(
                "ECU dash-01's report".to_owned()
            ))
        );
    }

    #[test]
    fn refuses_a_manifest_for_another_vehicle() {
        let key = Key::from_seed([1; 32]);
        let bytes = manifest(&key, signed(&key, report("7", "")));
        assert_eq!(
            check_vehicle_manifest(&bytes, "VIN-2", &registered(&key), &BTreeMap::new()),
            Err(ManifestError::WrongVehicle {
                expected: "VIN-2".to_owned(),
                received: VIN.to_owned(),
            })
        );
    }

    #[test]
    fn refuses_a_report_no_newer_than_the_last_one() {
        let key = Key::from_seed([1; 32]);
        let bytes = manifest(&key, signed(&key, report("7", "")));
        let last = BTreeMap::from([("dash-01".to_owned(), 7)]);
        assert_eq!(
            check_vehicle_manifest(&bytes, VIN, &registered(&key), &last),
            Err(ManifestError::Replayed {
                ecu: "dash-01".to_owned(),
                counter: 7,
                last: 7,
            })
        );
    }

    #[test]
    fn refuses_a_hex_signature_or_another_method() {
        let key = Key::from_seed([1; 32]);
        let mut document: Value =
            serde_json::from_slice(&manifest(&key, signed(&key, report("7", "")))).unwrap();
        let sig = document["signatures"][0]["sig"]
            .as_str()
            .unwrap()
            .to_owned();
        let raw = uptane_core::decode_base64(&sig).unwrap();
        document["signatures"][0]["sig"] = json!(hex(&raw));
        let as_hex = document.to_string().into_bytes();
        document["signatures"][0]["sig"] = json!(sig);
        document["signatures"][0]["method"] = json!("rsassa-pss");
        let other_method = document.to_string().into_bytes();
        for bytes in [as_hex, other_method] {
            assert_eq!(
                check_vehicle_manifest(&bytes, VIN, &registered(&key), &BTreeMap::new()),
                Err(ManifestError::BadSignature(
                    "the vehicle manifest".to_owned()
                ))
            );
        }
    }
}
