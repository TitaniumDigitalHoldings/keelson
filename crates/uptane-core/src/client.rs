//! Full verification on the Primary ECU (Uptane 2.1.0 section 5.4.4.2).

use std::collections::BTreeMap;

use crate::delegation;
use crate::director::{self, Assignment};
use crate::error::Error;
use crate::hash::Hashes;
use crate::ids::{EcuSerial, HardwareId};
use crate::image::ImageVerifier;
use crate::metadata::Target;
use crate::repository::{Fetcher, Limits, MetadataFile, RepositoryKind, TrustedRepository};
use crate::time::UtcTime;
use crate::vehicle::{InstalledImage, Vehicle};

/// An image that passed full verification for one ECU.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedImage {
    ecu: EcuSerial,
    hardware_id: HardwareId,
    filename: String,
    length: u64,
    hashes: Hashes,
    release_counter: u64,
}

impl ApprovedImage {
    /// The ECU that should install the image.
    pub fn ecu(&self) -> &EcuSerial {
        &self.ecu
    }

    /// That ECU's hardware.
    pub fn hardware_id(&self) -> &HardwareId {
        &self.hardware_id
    }

    /// The image's filename in the repositories.
    pub fn filename(&self) -> &str {
        &self.filename
    }

    /// The image's exact length in bytes.
    pub fn length(&self) -> u64 {
        self.length
    }

    /// The image's hashes, as both repositories signed them.
    pub fn hashes(&self) -> &Hashes {
        &self.hashes
    }

    /// The image's release counter.
    pub fn release_counter(&self) -> u64 {
        self.release_counter
    }

    /// A checker for the image's bytes, to run before installing it.
    pub fn verifier(&self) -> ImageVerifier {
        ImageVerifier::new(&self.filename, self.length, self.hashes.clone())
    }
}

/// The result of one update cycle.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outcome {
    /// Every ECU already runs what the Director assigns it.
    UpToDate,
    /// These images passed full verification and may be downloaded,
    /// checked with [`ApprovedImage::verifier`], and installed.
    Install(Vec<ApprovedImage>),
}

/// What a client has verified, kept so it survives a restart. Without it a
/// restarted vehicle would trust its factory Root again, so keys rotated out
/// would work again and metadata versions could go backwards (DECISIONS D26).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct SavedState {
    /// The Director's verified files, by name.
    pub director: BTreeMap<String, Vec<u8>>,
    /// The Image repository's verified files, by name.
    pub image: BTreeMap<String, Vec<u8>>,
    /// Per ECU, the highest release counter that passed full verification.
    pub release_floors: BTreeMap<EcuSerial, u64>,
}

/// The update client of a vehicle's Primary ECU.
#[derive(Debug, Clone)]
pub struct Client {
    director: TrustedRepository,
    image: TrustedRepository,
    vehicle: Vehicle,
    limits: Limits,
    /// Per ECU, the highest release counter that passed full verification.
    release_floors: BTreeMap<EcuSerial, u64>,
}

impl Client {
    /// Creates a client from the Director and Image Root metadata
    /// provisioned in the vehicle.
    ///
    /// # Errors
    ///
    /// Fails if either Root file is malformed or not signed by a threshold
    /// of its own root keys.
    pub fn new(director_root: &[u8], image_root: &[u8], vehicle: Vehicle) -> Result<Self, Error> {
        Ok(Self {
            director: TrustedRepository::new(RepositoryKind::Director, director_root)?,
            image: TrustedRepository::new(RepositoryKind::Image, image_root)?,
            vehicle,
            limits: Limits::default(),
            release_floors: BTreeMap::new(),
        })
    }

    /// Replaces the default byte and count limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
    }

    /// Restores a client from the Root files provisioned in the vehicle (as for
    /// [`Client::new`]) and what [`Client::saved_state`] returned before a
    /// restart, for the vehicle as the platform knows it now. Every saved Root
    /// must chain back to the provisioned one through the rotation checks of an
    /// update, so saved state alone cannot bring in new keys.
    ///
    /// # Errors
    ///
    /// Fails if a provisioned Root is invalid, a saved Root breaks the chain,
    /// or another saved file is malformed or not signed by a threshold of the
    /// keys its Root lists for its role.
    pub fn restore(
        director_root: &[u8],
        image_root: &[u8],
        saved: &SavedState,
        vehicle: Vehicle,
    ) -> Result<Self, Error> {
        Ok(Self {
            director: TrustedRepository::restore(
                RepositoryKind::Director,
                director_root,
                &saved.director,
            )?,
            image: TrustedRepository::restore(RepositoryKind::Image, image_root, &saved.image)?,
            vehicle,
            limits: Limits::default(),
            release_floors: saved.release_floors.clone(),
        })
    }

    /// Everything verified so far, for the platform to save and pass to
    /// [`Client::restore`] after a restart. Save it after every update cycle.
    pub fn saved_state(&self) -> SavedState {
        SavedState {
            director: self.director.saved_files(),
            image: self.image.saved_files(),
            release_floors: self.release_floors.clone(),
        }
    }

    /// The vehicle as this client knows it.
    pub fn vehicle(&self) -> &Vehicle {
        &self.vehicle
    }

    /// Records that an approved image is now installed on its ECU, so later
    /// cycles treat it as current and never accept a lower release counter.
    ///
    /// # Errors
    ///
    /// [`Error::UnknownEcu`] if the image's ECU is not part of the vehicle,
    /// and [`Error::ReleaseCounterRollback`] if the ECU already runs an
    /// image with a higher release counter.
    pub fn record_installed(&mut self, image: &ApprovedImage) -> Result<(), Error> {
        let installed = InstalledImage::new(
            &image.filename,
            image.length,
            image.hashes.clone(),
            image.release_counter,
        );
        self.record_installed_image(&image.ecu, installed)
    }

    /// Records that ECU `ecu` now runs `image`, with the same checks as
    /// [`Client::record_installed`]. For a platform that confirms an install
    /// after the client that approved it is gone, for example when the new
    /// image proves itself healthy after a restart; the platform keeps its
    /// own record of the approved image until then.
    ///
    /// # Errors
    ///
    /// As for [`Client::record_installed`].
    pub fn record_installed_image(
        &mut self,
        ecu: &EcuSerial,
        image: InstalledImage,
    ) -> Result<(), Error> {
        if let Some(current) = self.vehicle.installed(ecu) {
            if image.release_counter() < current.release_counter() {
                return Err(Error::ReleaseCounterRollback {
                    ecu: ecu.clone(),
                    floor: current.release_counter(),
                    received: image.release_counter(),
                });
            }
        }
        let counter = image.release_counter();
        if !self.vehicle.set_installed(ecu, image) {
            return Err(Error::UnknownEcu { ecu: ecu.clone() });
        }
        self.raise_release_floor(ecu, counter);
        Ok(())
    }

    /// Runs one full verification cycle (5.4.4.2) with `now` taken from the
    /// vehicle's secure time source (step 1).
    ///
    /// Each metadata file becomes trusted as soon as it passes its own
    /// checks, so an error later in the cycle does not undo it (DECISIONS
    /// D9). When anything is new, every image the Director lists, installed
    /// or not, is checked against the Image repository (step 10).
    ///
    /// # Errors
    ///
    /// Any [`Error`]: every check of 5.4.4.2 to 5.4.4.7 that fails is
    /// reported, and verification stops at the first one.
    pub fn update(&mut self, fetcher: &mut dyn Fetcher, now: UtcTime) -> Result<Outcome, Error> {
        // Steps 2 to 5: Director Root, Timestamp, Snapshot, Targets.
        self.director.refresh(fetcher, now, &self.limits)?;
        let director_file = format!(
            "{} {}",
            RepositoryKind::Director,
            MetadataFile::Targets.file_name()
        );
        let director_targets = self.director.targets().ok_or_else(|| Error::Missing {
            file: director_file.clone(),
        })?;
        let assignments = director::assignments(director_targets, &self.vehicle, &director_file)?;

        // Step 6: stop if every ECU already runs what it is assigned.
        if assignments
            .iter()
            .all(|assignment| self.is_installed(assignment))
        {
            return Ok(Outcome::UpToDate);
        }

        // Steps 6 to 9: Image Root, Timestamp, Snapshot, Targets.
        self.image.refresh(fetcher, now, &self.limits)?;

        // Steps 10 to 12, for every image the Director lists.
        let mut approved = Vec::new();
        for assignment in assignments {
            let image_target = delegation::find_image(
                &mut self.image,
                fetcher,
                now,
                &self.limits,
                &assignment.filename,
                &assignment.hardware_id,
            )?;
            check_match(&assignment, &image_target)?;
            self.check_release_counter(&assignment)?;
            if !self.is_installed(&assignment) {
                approved.push(ApprovedImage {
                    ecu: assignment.ecu,
                    hardware_id: assignment.hardware_id,
                    filename: assignment.filename,
                    length: assignment.target.length,
                    hashes: assignment.target.hashes,
                    release_counter: assignment.target.release_counter,
                });
            }
        }
        for image in &approved {
            self.raise_release_floor(&image.ecu, image.release_counter);
        }
        Ok(Outcome::Install(approved))
    }

    fn is_installed(&self, assignment: &Assignment) -> bool {
        self.vehicle
            .installed(&assignment.ecu)
            .is_some_and(|installed| {
                installed.is(
                    &assignment.filename,
                    assignment.target.length,
                    &assignment.target.hashes,
                )
            })
    }

    /// Step 12.3 and 5.4.3.4 step 5: the release counter never goes down.
    /// The floor is the higher of the installed image's counter and the
    /// highest counter ever approved for the ECU. Only images that passed
    /// full verification raise it, so a compromised Director alone can
    /// neither lower nor inflate it (5.2.3.1.1).
    fn check_release_counter(&self, assignment: &Assignment) -> Result<(), Error> {
        let installed = self
            .vehicle
            .installed(&assignment.ecu)
            .map_or(0, InstalledImage::release_counter);
        let approved = self
            .release_floors
            .get(&assignment.ecu)
            .copied()
            .unwrap_or(0);
        let floor = installed.max(approved);
        let received = assignment.target.release_counter;
        if received < floor {
            Err(Error::ReleaseCounterRollback {
                ecu: assignment.ecu.clone(),
                floor,
                received,
            })
        } else {
            Ok(())
        }
    }

    fn raise_release_floor(&mut self, ecu: &EcuSerial, counter: u64) {
        let floor = self.release_floors.entry(ecu.clone()).or_insert(0);
        *floor = (*floor).max(counter);
    }
}

/// Step 12.1 and 12.2: the Director and the Image repository must agree on
/// the image's length, hashes, hardware and release counter.
fn check_match(assignment: &Assignment, image: &Target) -> Result<(), Error> {
    let director = &assignment.target;
    let mismatch = |reason: String| Error::RepositoryMismatch {
        filename: assignment.filename.clone(),
        reason,
    };
    if director.length != image.length {
        return Err(mismatch(format!(
            "length {} in the Director, {} in the Image repository",
            director.length, image.length
        )));
    }
    if director.hashes != image.hashes {
        return Err(mismatch("the hashes differ".to_owned()));
    }
    if !image.hardware_ids.contains(&assignment.hardware_id) {
        return Err(mismatch(format!(
            "the Image repository does not approve it for hardware {}",
            assignment.hardware_id
        )));
    }
    if director.release_counter != image.release_counter {
        return Err(mismatch(format!(
            "release counter {} in the Director, {} in the Image repository",
            director.release_counter, image.release_counter
        )));
    }
    Ok(())
}
