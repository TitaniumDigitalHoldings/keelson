//! Uptane 2.1.0 full verification for a vehicle's Primary ECU.
//!
//! This crate decides whether an update may be installed. It checks the
//! Director and Image repository metadata exactly as the Uptane Standard
//! 2.1.0 section 5.4.4.2 describes, and refuses anything that fails, naming
//! the attack the check exists to stop.
//!
//! The crate does no I/O and reads no clock: the caller supplies metadata
//! through a fetcher and the current time from a secure source.

#![forbid(unsafe_code)]

mod canonical;
mod error;
mod hash;
mod ids;
mod image;
mod time;

pub use canonical::{encode as canonical_json, FloatNotAllowed};
pub use error::{Attack, Error};
pub use hash::{HashAlgorithm, Hashes};
pub use ids::{EcuSerial, HardwareId};
pub use image::ImageVerifier;
pub use time::UtcTime;
