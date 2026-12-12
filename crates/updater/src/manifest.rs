//! Signed version manifests (Uptane 2.1.0 section 5.4.2.1). The ECU version
//! report says which image the ECU runs and which attack it last refused,
//! signed with the ECU's own key; the vehicle version manifest carries the
//! reports to the Director, signed by the Primary. The field names are the
//! ones aktualizr sends, so a Director built for aktualizr can read them
//! (DECISIONS D30).

use std::fs;
use std::io;
use std::path::Path;

use ed25519_dalek::{Signer, SigningKey};
use serde_json::{json, Map, Value};
use uptane_core::{canonical_json, decode_hex, encode_base64, EcuSerial, FloatNotAllowed, UtcTime};

use crate::state::{hex, Image};

/// The ECU's own Ed25519 key, which signs its version reports. The Director
/// knows the public key from provisioning.
pub struct EcuKey(SigningKey);

impl EcuKey {
    /// Reads the key's 32-byte seed, written as 64 hex digits, from `path`.
    ///
    /// # Errors
    ///
    /// If the file cannot be read or does not hold a seed.
    pub fn load(path: &Path) -> io::Result<Self> {
        let text = fs::read_to_string(path)?;
        decode_hex(text.trim())
            .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
            .map(|seed| Self(SigningKey::from_bytes(&seed)))
            .ok_or_else(|| {
                io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("{}: not a 32-byte seed in hex", path.display()),
                )
            })
    }

    /// The public key in hex, which is also its key ID.
    pub fn public_hex(&self) -> String {
        hex(&self.0.verifying_key().to_bytes())
    }

    /// `signed` with this key's signature over its canonical form.
    fn sign(&self, signed: Value) -> Result<Value, FloatNotAllowed> {
        let signature = self.0.sign(&canonical_json(&signed)?);
        Ok(json!({
            "signatures": [{
                "keyid": self.public_hex(),
                "method": "ed25519",
                "sig": encode_base64(&signature.to_bytes()),
            }],
            "signed": signed,
        }))
    }
}

/// What one ECU reports to the Director.
#[derive(Debug, Clone, Copy)]
pub struct Report<'a> {
    /// The ECU.
    pub ecu: &'a EcuSerial,
    /// The image it runs: the last one confirmed healthy, not one on trial.
    pub installed: &'a Image,
    /// The attack the last check refused, or empty.
    pub attacks_detected: &'a str,
    /// One higher than the last report's counter.
    pub counter: u64,
    /// The latest time the ECU has verified (Uptane 5.4.2.1.1).
    pub trusted_time: UtcTime,
}

/// The vehicle version manifest of a vehicle whose Primary is its only ECU:
/// the ECU version report signed with `key`, inside a manifest for `vin`
/// that the Primary signs with the same key. Returned in canonical form.
///
/// As in aktualizr, the counter is a string, and it stands in for the nonce
/// Uptane lists: the Director refuses a report no newer than the last one.
///
/// # Errors
///
/// [`FloatNotAllowed`] never in practice: every number here is an integer.
pub fn vehicle_manifest(
    key: &EcuKey,
    vin: &str,
    report: &Report<'_>,
) -> Result<Vec<u8>, FloatNotAllowed> {
    let hashes: Map<String, Value> = report
        .installed
        .hashes
        .iter()
        .map(|(algorithm, digest)| (algorithm.name().to_owned(), json!(hex(digest))))
        .collect();
    let ecu_report = key.sign(json!({
        "ecu_serial": report.ecu.as_str(),
        "installed_image": {
            "filepath": report.installed.filename,
            "fileinfo": {"hashes": hashes, "length": report.installed.length},
        },
        "attacks_detected": report.attacks_detected,
        "report_counter": report.counter.to_string(),
        "trusted_time": report.trusted_time.to_string(),
    }))?;
    let mut reports = Map::new();
    reports.insert(report.ecu.as_str().to_owned(), ecu_report);
    let manifest = key.sign(json!({
        "vin": vin,
        "primary_ecu_serial": report.ecu.as_str(),
        "ecu_version_manifests": reports,
    }))?;
    canonical_json(&manifest)
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;

    use keelson_repo::manifest::{check_vehicle_manifest, EcuReport, ManifestError};
    use uptane_core::{EcuSerial, HashAlgorithm, Hashes, UtcTime};

    use super::{vehicle_manifest, EcuKey, Report};
    use crate::state::{hex, Image};
    use crate::testing::TempDir;

    fn key(dir: &TempDir, seed: u8) -> EcuKey {
        let path = dir.path().join(format!("ecu-{seed}"));
        std::fs::write(&path, format!("{}\n", hex(&[seed; 32]))).unwrap();
        EcuKey::load(&path).unwrap()
    }

    fn installed() -> Image {
        Image {
            filename: "dashboard-v2.img".to_owned(),
            length: 13,
            hashes: Hashes::new(vec![(HashAlgorithm::Sha256, vec![0xab; 32])]).unwrap(),
            release_counter: 2,
        }
    }

    #[test]
    fn the_director_reads_what_the_ecu_signed() {
        let dir = TempDir::new("manifest");
        let key = key(&dir, 7);
        let ecu = EcuSerial::new("dash-01").unwrap();
        let image = installed();
        let report = Report {
            ecu: &ecu,
            installed: &image,
            attacks_detected: "rollback attack refused",
            counter: 4,
            trusted_time: UtcTime::from_unix_seconds(0),
        };
        let bytes = vehicle_manifest(&key, "VIN-1", &report).unwrap();
        let keys = BTreeMap::from([("dash-01".to_owned(), key.public_hex())]);
        assert_eq!(
            check_vehicle_manifest(&bytes, "VIN-1", &keys, &BTreeMap::new()),
            Ok(vec![EcuReport {
                ecu: "dash-01".to_owned(),
                installed: "dashboard-v2.img".to_owned(),
                length: 13,
                sha256: hex(&[0xab; 32]),
                attacks_detected: "rollback attack refused".to_owned(),
                counter: 4,
            }])
        );
        // Signed by any other ECU key, the Director refuses it.
        let other = BTreeMap::from([("dash-01".to_owned(), self::key(&dir, 8).public_hex())]);
        assert_eq!(
            check_vehicle_manifest(&bytes, "VIN-1", &other, &BTreeMap::new()),
            Err(ManifestError::BadSignature(
                "the vehicle manifest".to_owned()
            ))
        );
    }

    #[test]
    fn a_key_file_must_hold_a_seed() {
        let dir = TempDir::new("manifest-key");
        let path = dir.path().join("ecu-key");
        for bad in ["", "abcd", &"zz".repeat(32)] {
            std::fs::write(&path, bad).unwrap();
            assert!(EcuKey::load(&path).is_err(), "{bad:?}");
        }
    }
}
