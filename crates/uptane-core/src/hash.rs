//! Expected file hashes and the code that checks bytes against them.

use std::collections::BTreeMap;
use std::fmt;

use sha2::{Digest, Sha256, Sha512};

/// A hash algorithm this client verifies. Any other is refused (RULEBOOK S5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum HashAlgorithm {
    /// SHA-256.
    Sha256,
    /// SHA-512.
    Sha512,
}

impl HashAlgorithm {
    /// The name metadata uses for this algorithm.
    pub fn name(self) -> &'static str {
        match self {
            Self::Sha256 => "sha256",
            Self::Sha512 => "sha512",
        }
    }

    /// The algorithm with this metadata name, if supported.
    pub fn from_name(name: &str) -> Option<Self> {
        match name {
            "sha256" => Some(Self::Sha256),
            "sha512" => Some(Self::Sha512),
            _ => None,
        }
    }

    /// Digest length in bytes.
    pub fn digest_len(self) -> usize {
        match self {
            Self::Sha256 => 32,
            Self::Sha512 => 64,
        }
    }
}

impl fmt::Display for HashAlgorithm {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.name())
    }
}

/// The expected hashes of one file: at least one, each of the right length.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Hashes(BTreeMap<HashAlgorithm, Vec<u8>>);

impl Hashes {
    /// Builds a set of expected hashes.
    ///
    /// Returns `None` if `digests` is empty, names an algorithm twice, or
    /// holds a digest of the wrong length for its algorithm.
    pub fn new(digests: impl IntoIterator<Item = (HashAlgorithm, Vec<u8>)>) -> Option<Self> {
        let mut map = BTreeMap::new();
        for (algorithm, digest) in digests {
            if digest.len() != algorithm.digest_len() || map.insert(algorithm, digest).is_some() {
                return None;
            }
        }
        (!map.is_empty()).then_some(Self(map))
    }

    /// Hashes `data` with every listed algorithm. Returns the first algorithm
    /// whose digest differs, or `None` if all match.
    pub fn mismatch(&self, data: &[u8]) -> Option<HashAlgorithm> {
        let mut hasher = Hasher::new(self);
        hasher.update(data);
        hasher.mismatch(self)
    }

    /// The listed algorithms and their expected digests.
    pub fn iter(&self) -> impl Iterator<Item = (HashAlgorithm, &[u8])> + '_ {
        self.0
            .iter()
            .map(|(algorithm, digest)| (*algorithm, digest.as_slice()))
    }
}

/// Hashes a stream of bytes with every algorithm a [`Hashes`] lists.
#[derive(Debug, Clone)]
pub(crate) struct Hasher {
    sha256: Option<Sha256>,
    sha512: Option<Sha512>,
}

impl Hasher {
    pub(crate) fn new(hashes: &Hashes) -> Self {
        Self {
            sha256: hashes
                .0
                .contains_key(&HashAlgorithm::Sha256)
                .then(Sha256::new),
            sha512: hashes
                .0
                .contains_key(&HashAlgorithm::Sha512)
                .then(Sha512::new),
        }
    }

    pub(crate) fn update(&mut self, data: &[u8]) {
        if let Some(sha256) = &mut self.sha256 {
            sha256.update(data);
        }
        if let Some(sha512) = &mut self.sha512 {
            sha512.update(data);
        }
    }

    pub(crate) fn mismatch(self, expected: &Hashes) -> Option<HashAlgorithm> {
        let mut actual = BTreeMap::new();
        if let Some(sha256) = self.sha256 {
            actual.insert(HashAlgorithm::Sha256, sha256.finalize().to_vec());
        }
        if let Some(sha512) = self.sha512 {
            actual.insert(HashAlgorithm::Sha512, sha512.finalize().to_vec());
        }
        expected
            .iter()
            .find(|(algorithm, digest)| actual.get(algorithm).map(Vec::as_slice) != Some(*digest))
            .map(|(algorithm, _)| algorithm)
    }
}

#[cfg(test)]
mod tests {
    use super::{HashAlgorithm, Hashes};
    use sha2::{Digest, Sha256, Sha512};

    fn hashes_of(data: &[u8]) -> Hashes {
        Hashes::new([
            (HashAlgorithm::Sha256, Sha256::digest(data).to_vec()),
            (HashAlgorithm::Sha512, Sha512::digest(data).to_vec()),
        ])
        .unwrap()
    }

    #[test]
    fn matching_bytes_pass_every_algorithm() {
        assert_eq!(hashes_of(b"image v2").mismatch(b"image v2"), None);
    }

    #[test]
    fn reports_the_algorithm_that_differs() {
        let mut hashes = hashes_of(b"image v2");
        hashes
            .0
            .insert(HashAlgorithm::Sha512, Sha512::digest(b"other").to_vec());
        assert_eq!(hashes.mismatch(b"image v2"), Some(HashAlgorithm::Sha512));
        assert_eq!(
            hashes_of(b"image v2").mismatch(b"image v3"),
            Some(HashAlgorithm::Sha256)
        );
    }

    #[test]
    fn known_sha256_vector() {
        // SHA-256 of "abc", FIPS 180-2 appendix B.1.
        let expected = [
            0xba, 0x78, 0x16, 0xbf, 0x8f, 0x01, 0xcf, 0xea, 0x41, 0x41, 0x40, 0xde, 0x5d, 0xae,
            0x22, 0x23, 0xb0, 0x03, 0x61, 0xa3, 0x96, 0x17, 0x7a, 0x9c, 0xb4, 0x10, 0xff, 0x61,
            0xf2, 0x00, 0x15, 0xad,
        ];
        let hashes = Hashes::new([(HashAlgorithm::Sha256, expected.to_vec())]).unwrap();
        assert_eq!(hashes.mismatch(b"abc"), None);
    }

    #[test]
    fn rejects_empty_duplicate_and_wrong_length_sets() {
        assert_eq!(Hashes::new([]), None);
        assert_eq!(Hashes::new([(HashAlgorithm::Sha256, vec![0; 31])]), None);
        assert_eq!(
            Hashes::new([
                (HashAlgorithm::Sha256, vec![0; 32]),
                (HashAlgorithm::Sha256, vec![1; 32])
            ]),
            None
        );
    }

    #[test]
    fn names_round_trip() {
        for algorithm in [HashAlgorithm::Sha256, HashAlgorithm::Sha512] {
            assert_eq!(HashAlgorithm::from_name(algorithm.name()), Some(algorithm));
        }
        assert_eq!(HashAlgorithm::from_name("sha1"), None);
        assert_eq!(HashAlgorithm::from_name("SHA256"), None);
    }
}
