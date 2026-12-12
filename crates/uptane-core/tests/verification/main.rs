//! Full verification against signed test repositories served from memory.

// Tests may use unchecked arithmetic and panics (RULEBOOK R2).
#![allow(
    clippy::arithmetic_side_effects,
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::indexing_slicing
)]

mod accepts;
mod endless_data;
mod freeze;
mod interop;
mod kit;
mod mismatch;
mod mix_and_match;
mod restart;
mod rollback;
mod signatures;
