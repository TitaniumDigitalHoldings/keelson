//! The vehicle side of Keelson on QNX: runs Uptane full verification
//! ([`uptane_core`]) against repositories reached over HTTP, installs an
//! approved image into the free A/B slot, and keeps it only if it reports
//! itself healthy in time; otherwise it switches back on its own.

#![forbid(unsafe_code)]
#![cfg_attr(test, allow(clippy::arithmetic_side_effects))]

mod agent;
mod config;
mod files;
mod http;
mod manifest;
mod slots;
mod state;
#[cfg(test)]
mod testing;

pub use agent::{AgentError, Event, ServiceAccount, Services, Updater};
pub use config::{Config, ConfigError};
pub use http::{Endpoint, HttpError};
pub use manifest::EcuKey;
pub use slots::{Slots, WriteError};
pub use state::{Image, Slot, State, StateError};
