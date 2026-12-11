# Keelson (working name): secure over-the-air updates for cars on QNX

> Draft, 2026-12-10. The name and the voice of this README wait for the owner's approval before the repository goes public.

A car's software update client has one job that matters more than any other: refuse anything the carmaker did not approve for that exact part of that exact car, even when the update server or a signing key has been stolen. This project is that refusal layer. It implements Uptane, the automotive industry's update-security standard, in Rust for QNX OS 8.0. It is meant to sit in front of an A/B updater such as Mender, deciding whether an update may be installed at all; it does not replace one.

## Status

Phase 1 is the verification core, `crates/uptane-core`, built and tested on the host. It does Uptane 2.1.0 full verification of the Director and Image repositories: Root rotation, Timestamp, Snapshot and Targets checks, delegations, the Director's ECU and hardware rules, release counters, and image length and hash checks. Every refusal names the attack it stopped.

Not yet done, and so not claimed: running on QNX in QEMU, the QNX layer (A/B boot images, security policy, SLM, `/dev/ota` resource manager), signed version manifests, and interop tests against aktualizr's `uptane-generator`.

## Build and test (host)

Requirements: Rust via rustup with the stable and `1.85.1` toolchains (1.85.1 is the Rust that QNX SDP 8.0.3 ships), `cargo-deny` and `cargo-audit`.

```sh
scripts/check.sh
```

That runs, and stops at the first failure:

| Check | Result on 2026-12-10 (WSL Ubuntu 24.04) |
|---|---|
| `cargo fmt --all --check` | pass |
| `cargo clippy --all-targets --locked -- -D warnings` (stable 1.100.1 and 1.85.1) | pass, 0 warnings |
| `cargo test --locked` (stable 1.100.1 and 1.85.1) | 130 passed, 0 failed (56 unit, 74 integration) |
| `cargo deny --locked check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo audit` | 0 vulnerabilities in 31 crates |

The core crate has `#![forbid(unsafe_code)]`. How the code is reviewed is in [RULEBOOK.md](RULEBOOK.md), every design choice is in [DECISIONS.md](DECISIONS.md), and how it lines up with UN R155, UN R156, ISO/SAE 21434, ISO 24089 and Uptane is in [STANDARDS-MAP.md](STANDARDS-MAP.md).

## Provenance

What this project builds on. Crates are the ones compiled into `uptane-core`; `cargo deny list` prints every crate with its license.

| Source | Author | Version | URL | License | Used for |
|---|---|---|---|---|---|
| ed25519-dalek | dalek-cryptography contributors | 3.0.0 | https://github.com/dalek-cryptography/curve25519-dalek | BSD-3-Clause | Ed25519 signature verification |
| curve25519-dalek | dalek-cryptography contributors | 5.1.0 | https://github.com/dalek-cryptography/curve25519-dalek | BSD-3-Clause | Curve arithmetic under ed25519-dalek |
| sha2 | RustCrypto developers | 0.11.0 | https://github.com/RustCrypto/hashes | MIT or Apache-2.0 | SHA-256 and SHA-512 |
| serde_json | serde-rs contributors | 1.0.157 | https://github.com/serde-rs/json | MIT or Apache-2.0 | JSON parsing |
| Uptane Standard for Design and Implementation | Uptane (IEEE-ISTO 6100) | 2.1.0 | https://uptane.org/docs/2.1.0/standard/uptane-standard | Community Specification License 1.0 | The verification procedure |
| Uptane Deployment Best Practices | Uptane | 2.1.0 | https://uptane.org/docs/2.1.0/deployment/best-practices | Apache-2.0 | Key layout, limits, time |
| aktualizr | Uptane project | master, read 2026-12-10 | https://github.com/uptane/aktualizr | MPL-2.0 | Read only, to match its metadata format; no code copied |
| Guides behind the rulebook | Google, SEI CERT, Rust library team | see RULEBOOK.md | see RULEBOOK.md | see RULEBOOK.md | Distilled review and coding rules |

## AI disclosure

Built with an AI-native process.
