//! Full verification on the Primary ECU (Uptane 2.1.0 section 5.4.4.2).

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

/// The update client of a vehicle's Primary ECU.
#[derive(Debug, Clone)]
pub struct Client {
    director: TrustedRepository,
    image: TrustedRepository,
    vehicle: Vehicle,
    limits: Limits,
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
        })
    }

    /// Replaces the default byte and count limits.
    pub fn with_limits(mut self, limits: Limits) -> Self {
        self.limits = limits;
        self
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
    /// [`Error::UnknownEcu`] if the image's ECU is not part of the vehicle.
    pub fn record_installed(&mut self, image: &ApprovedImage) -> Result<(), Error> {
        let installed = InstalledImage::new(
            &image.filename,
            image.length,
            image.hashes.clone(),
            image.release_counter,
        );
        if self.vehicle.set_installed(&image.ecu, installed) {
            Ok(())
        } else {
            Err(Error::UnknownEcu {
                ecu: image.ecu.clone(),
            })
        }
    }

    /// Runs one full verification cycle (5.4.4.2) with `now` taken from the
    /// vehicle's secure time source (step 1).
    ///
    /// On success the newly verified metadata becomes trusted. On any error
    /// nothing changes, and the error names the attack it refused.
    ///
    /// # Errors
    ///
    /// Any [`Error`]: every check of 5.4.4.2 to 5.4.4.7 that fails is
    /// reported, and verification stops at the first one.
    pub fn update(&mut self, fetcher: &mut dyn Fetcher, now: UtcTime) -> Result<Outcome, Error> {
        // Steps 2 to 5: Director Root, Timestamp, Snapshot, Targets.
        let director = self.director.refresh(fetcher, now, &self.limits)?;
        let director_file = format!(
            "{} {}",
            RepositoryKind::Director,
            MetadataFile::Targets.file_name()
        );
        let director_targets = director.targets().ok_or_else(|| Error::Missing {
            file: director_file.clone(),
        })?;
        let assignments = director::assignments(director_targets, &self.vehicle, &director_file)?;

        // Step 6: stop if every ECU already runs what it is assigned.
        let pending: Vec<Assignment> = assignments
            .into_iter()
            .filter(|assignment| !self.is_installed(assignment))
            .collect();
        if pending.is_empty() {
            self.director = director;
            return Ok(Outcome::UpToDate);
        }

        // Steps 6 to 9: Image Root, Timestamp, Snapshot, Targets.
        let mut image = self.image.refresh(fetcher, now, &self.limits)?;

        // Steps 10 to 12: every Director image must match the Image repository.
        let mut approved = Vec::with_capacity(pending.len());
        for assignment in pending {
            let image_target = delegation::find_image(
                &mut image,
                fetcher,
                now,
                &self.limits,
                &assignment.filename,
                &assignment.hardware_id,
            )?;
            check_match(&assignment, &image_target)?;
            self.check_release_counter(&assignment)?;
            approved.push(ApprovedImage {
                ecu: assignment.ecu,
                hardware_id: assignment.hardware_id,
                filename: assignment.filename,
                length: assignment.target.length,
                hashes: assignment.target.hashes,
                release_counter: assignment.target.release_counter,
            });
        }
        self.director = director;
        self.image = image;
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

    /// Step 12.3 and 5.4.3.4 step 5: the release counter never goes down,
    /// compared with both the installed image and the previously trusted
    /// Director assignment for the same ECU.
    fn check_release_counter(&self, assignment: &Assignment) -> Result<(), Error> {
        let installed = self
            .vehicle
            .installed(&assignment.ecu)
            .map_or(0, InstalledImage::release_counter);
        let previously_assigned = self
            .director
            .targets()
            .and_then(|targets| {
                targets
                    .targets
                    .values()
                    .find(|target| target.ecus.contains_key(&assignment.ecu))
            })
            .map_or(0, |target| target.release_counter);
        let floor = installed.max(previously_assigned);
        let received = assignment.target.release_counter;
        if received < floor {
            Err(Error::ReleaseCounterRollback {
                ecu: assignment.ecu.clone(),
                installed: floor,
                received,
            })
        } else {
            Ok(())
        }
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
