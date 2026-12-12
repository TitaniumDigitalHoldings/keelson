//! Uptane 2.1.0 full verification for a vehicle's Primary ECU.
//!
//! This crate decides whether an update may be installed. It checks the
//! Director and Image repository metadata following Uptane Standard 2.1.0
//! section 5.4.4.2, and refuses anything that fails, naming the attack the
//! check exists to stop. Where it departs from the standard's text, the
//! repository's DECISIONS.md says how and why.
//!
//! The crate does no I/O and reads no clock: the caller supplies metadata
//! through a [`Fetcher`] and the current time from a secure source.
//!
//! A cycle on the Primary:
//!
//! 1. [`Client::update`] verifies the Director and Image metadata.
//! 2. For each [`ApprovedImage`], download the image and feed it to
//!    [`ApprovedImage::verifier`]; install it only if
//!    [`ImageVerifier::finish`] succeeds.
//! 3. Call [`Client::record_installed`] once the ECU runs it.

#![forbid(unsafe_code)]
// Tests may use unchecked arithmetic (RULEBOOK R2); library code may not.
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod canonical;
mod client;
mod delegation;
mod director;
mod encoding;
mod error;
mod hash;
mod ids;
mod image;
mod keys;
mod metadata;
mod repository;
mod time;
mod vehicle;

pub use canonical::{encode as canonical_json, FloatNotAllowed};
pub use client::{ApprovedImage, Client, Outcome, SavedState};
pub use encoding::{decode_base64, decode_hex, encode_base64};
pub use error::{Attack, Error};
pub use hash::{HashAlgorithm, Hashes};
pub use ids::{EcuSerial, HardwareId};
pub use image::ImageVerifier;
pub use repository::{FetchError, Fetcher, Limits, MetadataFile, RepositoryKind};
pub use time::UtcTime;
pub use vehicle::{InstalledImage, Vehicle};
