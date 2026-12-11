//! The two image slots and the `current` link that says which one runs.
//!
//! An image is written into the slot that is not running, checked against
//! its signed length and hashes while it streams in, and synced. Only then
//! does `current` switch to it, by renaming a new symbolic link over the old
//! one, so a crash at any point leaves `current` pointing at a whole image.
//! The previous image stays in the other slot for rollback.

use std::fs::{self, File, Permissions};
use std::io::{self, Read, Write};
use std::os::unix::fs::{symlink, PermissionsExt};
use std::path::{Path, PathBuf};

use uptane_core::{Error, ImageVerifier};

use crate::files;
use crate::state::Slot;

/// Why an image was not written.
#[derive(Debug)]
pub enum WriteError {
    /// The bytes did not match the signed metadata; nothing was kept.
    Refused(Error),
    /// Reading the download or writing the slot failed.
    Io(io::Error),
}

impl From<io::Error> for WriteError {
    fn from(error: io::Error) -> Self {
        Self::Io(error)
    }
}

/// The slot files and the `current` link in the updater's state directory.
#[derive(Debug, Clone)]
pub struct Slots {
    dir: PathBuf,
}

impl Slots {
    /// Slots kept in `dir`.
    pub fn new(dir: &Path) -> Self {
        Self {
            dir: dir.to_owned(),
        }
    }

    /// The path the service manager runs: a link to the active slot.
    pub fn current(&self) -> PathBuf {
        self.dir.join("current")
    }

    /// Streams `download` into `slot`, checking it with `verifier`. The slot
    /// file is replaced only if every byte matched; it is made executable.
    /// A partial download is always deleted.
    ///
    /// # Errors
    ///
    /// [`WriteError::Refused`] if the image is too long, too short or has a
    /// wrong hash, [`WriteError::Io`] if the download or the write failed.
    pub fn write(
        &self,
        slot: Slot,
        download: &mut dyn Read,
        verifier: ImageVerifier,
    ) -> Result<(), WriteError> {
        let path = self.dir.join(slot.file_name());
        let temporary = path.with_extension("download");
        let result = Self::download_into(&temporary, download, verifier);
        if result.is_err() {
            // The download failed or was refused; the old slot file stays.
            let _ = fs::remove_file(&temporary);
            return result;
        }
        fs::rename(&temporary, &path)?;
        files::sync_parent(&path)?;
        Ok(())
    }

    fn download_into(
        temporary: &Path,
        download: &mut dyn Read,
        mut verifier: ImageVerifier,
    ) -> Result<(), WriteError> {
        let mut file = File::create(temporary)?;
        let mut buffer = [0_u8; 16 * 1024];
        loop {
            let count = download.read(&mut buffer)?;
            let Some(chunk) = buffer.get(..count) else {
                return Err(WriteError::Io(io::ErrorKind::InvalidData.into()));
            };
            if chunk.is_empty() {
                break;
            }
            verifier.update(chunk).map_err(WriteError::Refused)?;
            file.write_all(chunk)?;
        }
        verifier.finish().map_err(WriteError::Refused)?;
        file.set_permissions(Permissions::from_mode(0o755))?;
        file.sync_all()?;
        Ok(())
    }

    /// The slot `current` points at, or `None` if it points at neither.
    ///
    /// # Errors
    ///
    /// Any I/O error reading the link.
    pub fn linked(&self) -> io::Result<Option<Slot>> {
        let target = fs::read_link(self.current())?;
        Ok([Slot::A, Slot::B]
            .into_iter()
            .find(|slot| target.as_os_str() == slot.file_name()))
    }

    /// Points `current` at `slot`, atomically and durably.
    ///
    /// # Errors
    ///
    /// Any I/O error; `current` then still points where it did.
    pub fn activate(&self, slot: Slot) -> io::Result<()> {
        let link = self.current();
        let temporary = link.with_extension("new");
        match fs::remove_file(&temporary) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => return Err(error),
            _ => {}
        }
        symlink(slot.file_name(), &temporary)?;
        fs::rename(&temporary, &link)?;
        files::sync_parent(&link)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use uptane_core::{Attack, HashAlgorithm, Hashes};

    use crate::testing::TempDir;

    fn verifier_for(content: &[u8]) -> ImageVerifier {
        let hashes = Hashes::new([(HashAlgorithm::Sha256, Sha256::digest(content).to_vec())]);
        ImageVerifier::new("dashboard.img", content.len() as u64, hashes.unwrap())
    }

    #[test]
    fn writes_a_matching_image_and_switches_current_to_it() {
        let dir = TempDir::new("slots");
        let slots = Slots::new(dir.path());
        let image = b"#!/bin/sh\necho v2\n";
        slots
            .write(Slot::B, &mut &image[..], verifier_for(image))
            .unwrap();
        slots.activate(Slot::A).unwrap();
        slots.activate(Slot::B).unwrap();
        assert_eq!(
            fs::read_link(slots.current()).unwrap(),
            PathBuf::from("slot-b")
        );
        assert_eq!(fs::read(slots.current()).unwrap(), image);
        let mode = fs::metadata(dir.path().join("slot-b"))
            .unwrap()
            .permissions()
            .mode();
        assert_eq!(mode & 0o777, 0o755);
    }

    #[test]
    fn keeps_nothing_of_an_image_with_a_wrong_hash() {
        let dir = TempDir::new("slots-hash");
        let slots = Slots::new(dir.path());
        fs::write(dir.path().join("slot-b"), b"previous image").unwrap();
        let error = slots
            .write(Slot::B, &mut &b"tampered"[..], verifier_for(b"original"))
            .unwrap_err();
        let WriteError::Refused(error) = error else {
            panic!("{error:?}")
        };
        assert_eq!(error.attack(), Some(Attack::ArbitrarySoftware));
        assert_eq!(
            fs::read(dir.path().join("slot-b")).unwrap(),
            b"previous image"
        );
        assert!(!dir.path().join("slot-b.download").exists());
    }

    #[test]
    fn stops_an_image_that_is_longer_than_signed() {
        let dir = TempDir::new("slots-long");
        let slots = Slots::new(dir.path());
        let mut endless = std::io::repeat(b'x').take(1 << 20);
        let error = slots
            .write(Slot::A, &mut endless, verifier_for(b"short"))
            .unwrap_err();
        let WriteError::Refused(error) = error else {
            panic!("{error:?}")
        };
        assert_eq!(error.attack(), Some(Attack::EndlessData));
    }
}
