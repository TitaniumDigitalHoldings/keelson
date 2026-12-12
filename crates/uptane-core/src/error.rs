//! Why an update was refused.
//!
//! Every refusal says what failed in plain words and, where it applies,
//! which attack from Uptane 2.1.0 section 4.3 the check exists to stop.

use std::fmt;

use crate::ids::{EcuSerial, HardwareId};
use crate::time::UtcTime;

/// The attack classes of Uptane 2.1.0 section 4.3 that a refusal guards against.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Attack {
    /// Older metadata or an older image presented as current (4.3.3).
    Rollback,
    /// Stale metadata replayed so the vehicle never sees new updates (4.3.2).
    Freeze,
    /// Files combined in a way no repository published together (4.3.3).
    MixAndMatch,
    /// Software the carmaker did not approve for this ECU (4.3.4).
    ArbitrarySoftware,
    /// More data than any valid file can hold (4.3.3).
    EndlessData,
}

impl fmt::Display for Attack {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Rollback => "rollback attack",
            Self::Freeze => "freeze attack",
            Self::MixAndMatch => "mix-and-match attack",
            Self::ArbitrarySoftware => "arbitrary software attack",
            Self::EndlessData => "endless data attack",
        })
    }
}

/// A refused update, or a failure to complete verification.
///
/// `file` fields name the repository and file, for example
/// `Director timestamp.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Error {
    /// A file was larger than its byte limit.
    TooLarge {
        /// The file.
        file: String,
        /// The limit in bytes.
        limit: usize,
    },
    /// A file is not well-formed metadata of the expected kind.
    Malformed {
        /// The file.
        file: String,
        /// What is wrong with it.
        reason: String,
    },
    /// A file uses a feature this client does not implement, so it is refused.
    Unsupported {
        /// The file.
        file: String,
        /// The feature.
        feature: String,
    },
    /// The repository did not provide a file verification needs.
    Missing {
        /// The file.
        file: String,
    },
    /// The transport failed to deliver a file.
    Fetch {
        /// The file.
        file: String,
        /// The transport's explanation.
        reason: String,
    },
    /// Fewer distinct trusted keys signed a file than its role requires.
    Threshold {
        /// The file.
        file: String,
        /// Distinct trusted keys with a valid signature.
        valid: usize,
        /// Keys required.
        threshold: u64,
    },
    /// A file's version is lower than the version already trusted.
    VersionRollback {
        /// The file.
        file: String,
        /// The trusted version.
        trusted: u64,
        /// The version received.
        received: u64,
    },
    /// The next Root file did not carry the next version number.
    RootVersion {
        /// The file.
        file: String,
        /// The version that had to come next.
        expected: u64,
        /// The version received.
        received: u64,
    },
    /// A file is past its expiry time.
    Expired {
        /// The file.
        file: String,
        /// When it expired.
        expires: UtcTime,
    },
    /// A file does not match what the file listing it says about it.
    Inconsistent {
        /// The file.
        file: String,
        /// The disagreement.
        reason: String,
    },
    /// A Snapshot stopped listing a Targets file that the trusted Snapshot listed.
    TargetsRemoved {
        /// The Snapshot file.
        file: String,
        /// The Targets file that disappeared.
        targets: String,
    },
    /// More Root versions arrived in one cycle than the limit allows.
    TooManyRootRotations {
        /// The limit.
        limit: u64,
    },
    /// The delegation search visited more roles than the limit allows.
    TooManyDelegations {
        /// The limit.
        limit: usize,
    },
    /// The Director's Targets metadata delegates, which the Director must never do.
    DirectorDelegates,
    /// The Director named an ECU that is not part of this vehicle.
    UnknownEcu {
        /// The ECU.
        ecu: EcuSerial,
    },
    /// The Director assigned more than one image to the same ECU.
    DuplicateEcu {
        /// The ECU.
        ecu: EcuSerial,
    },
    /// An image is meant for different hardware than the ECU it was sent to.
    HardwareMismatch {
        /// The ECU.
        ecu: EcuSerial,
        /// The ECU's hardware.
        expected: HardwareId,
        /// The hardware the metadata names.
        received: HardwareId,
    },
    /// The ECU is configured not to accept an image with this filename.
    ImageNotAllowed {
        /// The ECU.
        ecu: EcuSerial,
        /// The image filename.
        filename: String,
    },
    /// An image's release counter is below the ECU's floor.
    ReleaseCounterRollback {
        /// The ECU.
        ecu: EcuSerial,
        /// The lowest release counter the ECU may accept: the higher of its
        /// installed image's and the highest that passed full verification
        /// (DECISIONS D9).
        floor: u64,
        /// The new image's release counter.
        received: u64,
    },
    /// Director metadata with no images does not name this vehicle, so it may
    /// be a replay from another vehicle.
    VehicleMismatch {
        /// This vehicle's identifier.
        expected: String,
    },
    /// The Image repository has no signed metadata for an image the Director named.
    ImageNotFound {
        /// The image filename.
        filename: String,
    },
    /// The Director and Image repositories disagree about an image.
    RepositoryMismatch {
        /// The image filename.
        filename: String,
        /// The disagreement.
        reason: String,
    },
    /// An image's length differs from its metadata.
    ImageLength {
        /// The image filename.
        filename: String,
        /// The length in the metadata.
        expected: u64,
        /// The length received, or received so far when it ran over.
        received: u64,
    },
    /// An image's hash differs from its metadata.
    ImageHash {
        /// The image filename.
        filename: String,
        /// The hash algorithm that disagreed.
        algorithm: &'static str,
    },
}

impl Error {
    /// The attack this refusal guards against, if the failure is one.
    pub fn attack(&self) -> Option<Attack> {
        match self {
            Self::TooLarge { .. }
            | Self::TooManyRootRotations { .. }
            | Self::TooManyDelegations { .. } => Some(Attack::EndlessData),
            Self::ImageLength {
                expected, received, ..
            } if received > expected => Some(Attack::EndlessData),
            Self::Threshold { .. }
            | Self::DirectorDelegates
            | Self::UnknownEcu { .. }
            | Self::HardwareMismatch { .. }
            | Self::ImageNotAllowed { .. }
            | Self::ImageNotFound { .. }
            | Self::RepositoryMismatch { .. }
            | Self::ImageLength { .. }
            | Self::ImageHash { .. } => Some(Attack::ArbitrarySoftware),
            Self::VersionRollback { .. }
            | Self::RootVersion { .. }
            | Self::TargetsRemoved { .. }
            | Self::ReleaseCounterRollback { .. } => Some(Attack::Rollback),
            Self::Expired { .. } | Self::VehicleMismatch { .. } => Some(Attack::Freeze),
            Self::Inconsistent { .. } | Self::DuplicateEcu { .. } => Some(Attack::MixAndMatch),
            Self::Malformed { .. }
            | Self::Unsupported { .. }
            | Self::Missing { .. }
            | Self::Fetch { .. } => None,
        }
    }

    fn describe(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::TooLarge { file, limit } => write!(f, "{file} is larger than {limit} bytes"),
            Self::Malformed { file, reason } => write!(f, "{file} is malformed: {reason}"),
            Self::Unsupported { file, feature } => {
                write!(f, "{file} uses {feature}, which this client does not support")
            }
            Self::Missing { file } => write!(f, "the repository did not provide {file}"),
            Self::Fetch { file, reason } => write!(f, "could not fetch {file}: {reason}"),
            Self::Threshold {
                file,
                valid,
                threshold,
            } => write!(
                f,
                "{file} is signed by {valid} trusted key(s) but needs {threshold}"
            ),
            Self::VersionRollback {
                file,
                trusted,
                received,
            } => write!(
                f,
                "{file} is version {received}, older than trusted version {trusted}"
            ),
            Self::RootVersion {
                file,
                expected,
                received,
            } => write!(f, "{file} is version {received}, expected {expected}"),
            Self::Expired { file, expires } => write!(f, "{file} expired at {expires}"),
            Self::Inconsistent { file, reason } => write!(f, "{file} {reason}"),
            Self::TargetsRemoved { file, targets } => {
                write!(f, "{file} no longer lists {targets}")
            }
            Self::TooManyRootRotations { limit } => {
                write!(f, "more than {limit} new Root versions in one update cycle")
            }
            Self::TooManyDelegations { limit } => {
                write!(f, "delegation search visited more than {limit} roles")
            }
            Self::DirectorDelegates => {
                f.write_str("the Director's Targets metadata delegates, which is not allowed")
            }
            Self::UnknownEcu { ecu } => write!(f, "ECU {ecu} is not part of this vehicle"),
            Self::DuplicateEcu { ecu } => {
                write!(f, "the Director assigned more than one image to ECU {ecu}")
            }
            Self::HardwareMismatch {
                ecu,
                expected,
                received,
            } => write!(
                f,
                "image for ECU {ecu} is built for hardware {received}, but the ECU is {expected}"
            ),
            Self::ImageNotAllowed { ecu, filename } => {
                write!(f, "ECU {ecu} does not accept an image named {filename}")
            }
            Self::ReleaseCounterRollback {
                ecu,
                floor,
                received,
            } => write!(
                f,
                "image for ECU {ecu} has release counter {received}, below the {floor} this ECU has already reached"
            ),
            Self::VehicleMismatch { expected } => write!(
                f,
                "Director metadata with no images does not name vehicle {expected}"
            ),
            Self::ImageNotFound { filename } => {
                write!(f, "the Image repository has no signed metadata for {filename}")
            }
            Self::RepositoryMismatch { filename, reason } => {
                write!(f, "Director and Image repository disagree on {filename}: {reason}")
            }
            Self::ImageLength {
                filename,
                expected,
                received,
            } => write!(
                f,
                "{filename} is {received} bytes, but its metadata says {expected}"
            ),
            Self::ImageHash {
                filename,
                algorithm,
            } => write!(f, "{filename} does not match its {algorithm} hash"),
        }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.describe(f)?;
        match self.attack() {
            Some(attack) => write!(f, " ({attack} refused)"),
            None => Ok(()),
        }
    }
}

impl std::error::Error for Error {}

#[cfg(test)]
mod tests {
    use super::{Attack, Error};

    #[test]
    fn names_the_attack_in_the_message() {
        let error = Error::VersionRollback {
            file: "Director targets.json".to_owned(),
            trusted: 5,
            received: 3,
        };
        assert_eq!(error.attack(), Some(Attack::Rollback));
        assert_eq!(
            error.to_string(),
            "Director targets.json is version 3, older than trusted version 5 (rollback attack refused)"
        );
    }

    #[test]
    fn image_overrun_is_endless_data_and_shortfall_is_not() {
        let over = Error::ImageLength {
            filename: "app.img".to_owned(),
            expected: 10,
            received: 11,
        };
        let short = Error::ImageLength {
            filename: "app.img".to_owned(),
            expected: 10,
            received: 9,
        };
        assert_eq!(over.attack(), Some(Attack::EndlessData));
        assert_eq!(short.attack(), Some(Attack::ArbitrarySoftware));
    }

    #[test]
    fn transport_failures_name_no_attack() {
        let error = Error::Fetch {
            file: "Image root.json".to_owned(),
            reason: "timed out".to_owned(),
        };
        assert_eq!(error.attack(), None);
        assert_eq!(
            error.to_string(),
            "could not fetch Image root.json: timed out"
        );
    }
}
