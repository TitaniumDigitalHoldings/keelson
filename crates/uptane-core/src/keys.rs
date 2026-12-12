//! Public keys and signature thresholds.

use std::collections::{BTreeMap, BTreeSet};

use ed25519_dalek::{Signature, VerifyingKey};

use crate::encoding;
use crate::error::Error;

/// A public key listed in Root or delegation metadata.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub(crate) enum PublicKey {
    /// An Ed25519 key, 32 bytes.
    Ed25519([u8; 32]),
    /// A key type this client does not verify. It can never count toward a
    /// threshold, so a role that depends on it fails closed.
    Unsupported,
}

/// Keys by key ID, as listed in Root or delegation metadata.
pub(crate) type KeyMap = BTreeMap<String, PublicKey>;

/// The keys a role trusts and how many of them must sign.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct RoleKeys {
    pub(crate) keyids: BTreeSet<String>,
    pub(crate) threshold: u64,
}

impl RoleKeys {
    /// The role's keys by material, used to tell whether a role's keys
    /// changed between two Root versions.
    pub(crate) fn key_set(&self, keys: &KeyMap) -> BTreeSet<PublicKey> {
        self.keyids
            .iter()
            .filter_map(|keyid| keys.get(keyid).cloned())
            .collect()
    }
}

/// One entry of a metadata file's `signatures` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct SignatureEntry {
    pub(crate) keyid: String,
    pub(crate) sig: String,
}

/// Checks that at least `role.threshold` distinct trusted keys produced a
/// valid signature over `message` (RULEBOOK U2, DECISIONS D7).
///
/// Signatures by keys the role does not list, signatures that do not decode
/// and signatures that do not verify are not counted. A key listed under
/// two key IDs, or signing twice, counts once.
///
/// Only the first signature entry for each key ID is tried, and checking
/// stops once the threshold is met, so a file padded with junk signatures
/// costs at most one verification per key the role lists (RULEBOOK S2).
pub(crate) fn check_threshold(
    file: &str,
    message: &[u8],
    signatures: &[SignatureEntry],
    role: &RoleKeys,
    keys: &KeyMap,
) -> Result<(), Error> {
    let met = |count: usize| {
        role.threshold >= 1 && u64::try_from(count).is_ok_and(|count| count >= role.threshold)
    };
    let mut signers = BTreeSet::new();
    let mut tried = BTreeSet::new();
    for entry in signatures {
        if met(signers.len()) {
            break;
        }
        if !role.keyids.contains(&entry.keyid) || !tried.insert(entry.keyid.as_str()) {
            continue;
        }
        let Some(PublicKey::Ed25519(public)) = keys.get(&entry.keyid) else {
            continue;
        };
        if signers.contains(public) {
            continue;
        }
        let Some(signature) = decode_signature(&entry.sig) else {
            continue;
        };
        let Ok(key) = VerifyingKey::from_bytes(public) else {
            continue;
        };
        if key
            .verify_strict(message, &Signature::from_bytes(&signature))
            .is_ok()
        {
            signers.insert(*public);
        }
    }
    let valid = signers.len();
    if met(valid) {
        Ok(())
    } else {
        Err(Error::Threshold {
            file: file.to_owned(),
            valid,
            threshold: role.threshold,
        })
    }
}

/// An Ed25519 signature is 64 bytes: 128 characters in hex (the TUF
/// specification) or 88 in padded base64 (aktualizr). The lengths cannot
/// collide, so the encoding is never ambiguous (DECISIONS D8).
fn decode_signature(text: &str) -> Option<[u8; 64]> {
    let bytes = match text.len() {
        128 => encoding::decode_hex(text)?,
        88 => encoding::decode_base64(text)?,
        _ => return None,
    };
    bytes.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::{check_threshold, KeyMap, PublicKey, RoleKeys, SignatureEntry};
    use crate::error::Error;
    use ed25519_dalek::{Signer, SigningKey};

    const MESSAGE: &[u8] = br#"{"_type":"timestamp","version":1}"#;

    fn signing_key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }

    fn public(seed: u8) -> PublicKey {
        PublicKey::Ed25519(signing_key(seed).verifying_key().to_bytes())
    }

    fn hex(bytes: &[u8]) -> String {
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut out = String::new();
        for &b in bytes {
            out.push(char::from(DIGITS[usize::from(b >> 4)]));
            out.push(char::from(DIGITS[usize::from(b & 15)]));
        }
        out
    }

    fn base64(bytes: &[u8]) -> String {
        const ALPHABET: &[u8; 64] =
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
        let mut out = String::new();
        for chunk in bytes.chunks(3) {
            let word = chunk
                .iter()
                .chain(std::iter::repeat(&0))
                .take(3)
                .fold(0u32, |acc, &b| (acc << 8) | u32::from(b));
            for i in 0..4 {
                if i <= chunk.len() {
                    out.push(char::from(ALPHABET[((word >> (18 - 6 * i)) & 63) as usize]));
                } else {
                    out.push('=');
                }
            }
        }
        out
    }

    fn sign(keyid: &str, seed: u8) -> SignatureEntry {
        SignatureEntry {
            keyid: keyid.to_owned(),
            sig: hex(&signing_key(seed).sign(MESSAGE).to_bytes()),
        }
    }

    fn setup(threshold: u64) -> (RoleKeys, KeyMap) {
        let keys: KeyMap = [("k1", 1), ("k2", 2), ("k3", 3)]
            .into_iter()
            .map(|(id, seed)| (id.to_owned(), public(seed)))
            .collect();
        let role = RoleKeys {
            keyids: ["k1", "k2", "k3"].into_iter().map(str::to_owned).collect(),
            threshold,
        };
        (role, keys)
    }

    fn valid_count(result: Result<(), Error>) -> Option<usize> {
        match result {
            Err(Error::Threshold { valid, .. }) => Some(valid),
            _ => None,
        }
    }

    #[test]
    fn two_of_three_distinct_keys_meet_threshold_two() {
        let (role, keys) = setup(2);
        let signatures = [sign("k1", 1), sign("k3", 3)];
        assert_eq!(
            check_threshold("f", MESSAGE, &signatures, &role, &keys),
            Ok(())
        );
    }

    #[test]
    fn one_key_signing_twice_counts_once() {
        let (role, keys) = setup(2);
        let signatures = [sign("k1", 1), sign("k1", 1)];
        let result = check_threshold("f", MESSAGE, &signatures, &role, &keys);
        assert_eq!(valid_count(result), Some(1));
    }

    #[test]
    fn one_key_under_two_key_ids_counts_once() {
        let (mut role, mut keys) = setup(2);
        keys.insert("k1-again".to_owned(), public(1));
        role.keyids.insert("k1-again".to_owned());
        let signatures = [sign("k1", 1), sign("k1-again", 1)];
        let result = check_threshold("f", MESSAGE, &signatures, &role, &keys);
        assert_eq!(valid_count(result), Some(1));
    }

    #[test]
    fn ignores_untrusted_invalid_and_undecodable_signatures() {
        let (role, mut keys) = setup(1);
        keys.insert("outsider".to_owned(), public(9));
        let mut tampered = sign("k2", 2);
        tampered.sig.replace_range(0..2, "00");
        let signatures = [
            sign("outsider", 9),
            sign("k1", 4),
            tampered,
            SignatureEntry {
                keyid: "k3".to_owned(),
                sig: "zz".to_owned(),
            },
        ];
        let result = check_threshold("f", MESSAGE, &signatures, &role, &keys);
        assert_eq!(valid_count(result), Some(0));
    }

    #[test]
    fn accepts_base64_signatures() {
        let (role, keys) = setup(1);
        let entry = SignatureEntry {
            keyid: "k2".to_owned(),
            sig: base64(&signing_key(2).sign(MESSAGE).to_bytes()),
        };
        assert_eq!(entry.sig.len(), 88);
        assert_eq!(
            check_threshold("f", MESSAGE, &[entry], &role, &keys),
            Ok(())
        );
    }

    #[test]
    fn signature_over_other_bytes_does_not_count() {
        let (role, keys) = setup(1);
        let entry = sign("k1", 1);
        let result = check_threshold("f", b"other message", &[entry], &role, &keys);
        assert_eq!(valid_count(result), Some(0));
    }

    #[test]
    fn unsupported_keys_never_count() {
        let (role, mut keys) = setup(1);
        keys.insert("k1".to_owned(), PublicKey::Unsupported);
        let result = check_threshold("f", MESSAGE, &[sign("k1", 1)], &role, &keys);
        assert_eq!(valid_count(result), Some(0));
    }

    #[test]
    fn junk_signatures_cost_one_attempt_per_key_id() {
        let (role, keys) = setup(1);
        let junk = SignatureEntry {
            keyid: "k1".to_owned(),
            sig: "00".repeat(64),
        };
        let mut signatures = vec![junk; 100_000];
        signatures.push(sign("k2", 2));
        assert_eq!(
            check_threshold("f", MESSAGE, &signatures, &role, &keys),
            Ok(())
        );
    }

    #[test]
    fn only_the_first_entry_for_a_key_id_counts() {
        let (role, keys) = setup(1);
        let junk = SignatureEntry {
            keyid: "k1".to_owned(),
            sig: "00".repeat(64),
        };
        let signatures = [junk, sign("k1", 1)];
        let result = check_threshold("f", MESSAGE, &signatures, &role, &keys);
        assert_eq!(valid_count(result), Some(0));
    }

    #[test]
    fn threshold_zero_never_passes() {
        let (role, keys) = setup(0);
        let result = check_threshold("f", MESSAGE, &[sign("k1", 1)], &role, &keys);
        assert_eq!(valid_count(result), Some(1));
    }
}
