//! Checking image bytes before anything is installed (Uptane 2.1.0
//! section 5.4.3.4 step 7).

use crate::error::Error;
use crate::hash::{Hasher, Hashes};

/// Checks a downloaded image, chunk by chunk, against its length and hashes.
///
/// Feed every chunk to [`update`](Self::update), then call
/// [`finish`](Self::finish). Install the image only if `finish` succeeds.
#[derive(Debug, Clone)]
pub struct ImageVerifier {
    filename: String,
    length: u64,
    received: u64,
    hashes: Hashes,
    hasher: Hasher,
}

impl ImageVerifier {
    /// Starts checking the image `filename`, which must be exactly `length`
    /// bytes and match every hash in `hashes`.
    pub fn new(filename: &str, length: u64, hashes: Hashes) -> Self {
        let hasher = Hasher::new(&hashes);
        Self {
            filename: filename.to_owned(),
            length,
            received: 0,
            hashes,
            hasher,
        }
    }

    /// Adds the next chunk of the image.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ImageLength`] as soon as more bytes arrive than the
    /// metadata allows, so an endless download can be cut off. Bytes past the
    /// limit are counted but not hashed, so `finish` also fails.
    pub fn update(&mut self, chunk: &[u8]) -> Result<(), Error> {
        let chunk_len = u64::try_from(chunk.len()).unwrap_or(u64::MAX);
        let total = self.received.saturating_add(chunk_len);
        let within = total <= self.length;
        if within {
            self.hasher.update(chunk);
        }
        self.received = total;
        if within {
            Ok(())
        } else {
            Err(self.length_error())
        }
    }

    /// Confirms the image had exactly the expected length and every hash matches.
    ///
    /// # Errors
    ///
    /// Returns [`Error::ImageLength`] if the length differs and
    /// [`Error::ImageHash`] if any hash differs.
    pub fn finish(self) -> Result<(), Error> {
        if self.received != self.length {
            return Err(self.length_error());
        }
        match self.hasher.mismatch(&self.hashes) {
            Some(algorithm) => Err(Error::ImageHash {
                filename: self.filename,
                algorithm: algorithm.name(),
            }),
            None => Ok(()),
        }
    }

    fn length_error(&self) -> Error {
        Error::ImageLength {
            filename: self.filename.clone(),
            expected: self.length,
            received: self.received,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::ImageVerifier;
    use crate::error::{Attack, Error};
    use crate::hash::{HashAlgorithm, Hashes};
    use sha2::{Digest, Sha256, Sha512};

    const IMAGE: &[u8] = b"dashboard service v2";

    fn verifier() -> ImageVerifier {
        let hashes = Hashes::new([
            (HashAlgorithm::Sha256, Sha256::digest(IMAGE).to_vec()),
            (HashAlgorithm::Sha512, Sha512::digest(IMAGE).to_vec()),
        ])
        .unwrap();
        ImageVerifier::new("dashboard.img", u64::try_from(IMAGE.len()).unwrap(), hashes)
    }

    #[test]
    fn accepts_the_exact_image_in_chunks() {
        let mut check = verifier();
        for chunk in IMAGE.chunks(3) {
            check.update(chunk).unwrap();
        }
        assert_eq!(check.finish(), Ok(()));
    }

    #[test]
    fn refuses_a_modified_image() {
        let mut check = verifier();
        check.update(b"dashboard service v3").unwrap();
        let error = check.finish().unwrap_err();
        assert!(matches!(
            error,
            Error::ImageHash {
                algorithm: "sha256",
                ..
            }
        ));
        assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
    }

    #[test]
    fn cuts_off_an_endless_image() {
        let mut check = verifier();
        check.update(IMAGE).unwrap();
        let error = check.update(b"and more").unwrap_err();
        assert_eq!(error.attack(), Some(Attack::EndlessData));
        assert!(matches!(check.finish(), Err(Error::ImageLength { .. })));
    }

    #[test]
    fn refuses_a_truncated_image() {
        let mut check = verifier();
        check.update(&IMAGE[..5]).unwrap();
        let error = check.finish().unwrap_err();
        assert_eq!(
            error,
            Error::ImageLength {
                filename: "dashboard.img".to_owned(),
                expected: 20,
                received: 5,
            }
        );
    }
}
