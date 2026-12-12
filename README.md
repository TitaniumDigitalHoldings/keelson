# Keelson (working name): secure over-the-air updates for cars on QNX

> Draft, 2026-12-10. The name and the voice of this README wait for the owner's approval before the repository goes public.

A car's software update client has one job that matters more than any other: refuse anything the carmaker did not approve for that exact part of that exact car, even when the update server or a signing key has been stolen. This project is that refusal layer. It implements Uptane, the automotive industry's update-security standard, in Rust for QNX OS 8.0. It is meant to sit in front of an A/B updater such as Mender, deciding whether an update may be installed at all; it does not replace one.

## Status

Phase 1 is the verification core, `crates/uptane-core`, built and tested on the host. It does Uptane 2.1.0 full verification of the Director and Image repositories: Root rotation, Timestamp, Snapshot and Targets checks, delegations, the Director's ECU and hardware rules, release counters, and image length and hash checks. Every refusal names the attack it stopped.

The same tests pass on QNX OS 8.0 x86_64 in QEMU (see below).

Not yet done, and so not claimed: the QNX layer (A/B boot images, security policy, SLM, `/dev/ota` resource manager), signed version manifests, and interop tests against aktualizr's `uptane-generator`.

## Build and test (host)

Requirements: Rust via rustup with the stable and `1.85.1` toolchains (1.85.1 is the minimum supported Rust version, the one QNX ships in its own Rust package), `cargo-deny` and `cargo-audit`.

```sh
scripts/check.sh
```

That runs, and stops at the first failure:

| Check | Result on 2026-12-10 (WSL Ubuntu 24.04) |
|---|---|
| `cargo fmt --all --check` | pass |
| `cargo clippy --all-targets --locked -- -D warnings` (stable 1.100.1 and 1.85.1) | pass, 0 warnings |
| `cargo test --locked` (stable 1.100.1 and 1.85.1) | 179 passed, 0 failed: uptane-core 138 (56 unit, 82 integration), updater 36 (19 unit, 17 end-to-end over HTTP), keelson-ffi 3, keelson-repo 2 |
| `cargo deny --locked check` | advisories ok, bans ok, licenses ok, sources ok |
| `cargo audit` | 0 vulnerabilities in 31 crates |

The core crate has `#![forbid(unsafe_code)]`. How the code is reviewed is in [RULEBOOK.md](RULEBOOK.md), every design choice is in [DECISIONS.md](DECISIONS.md), and how it lines up with UN R155, UN R156, ISO/SAE 21434, ISO 24089 and Uptane is in [STANDARDS-MAP.md](STANDARDS-MAP.md).

## Build and test on QNX OS 8.0 (x86_64, QEMU)

Requirements: QNX SDP 8.0 with the free non-commercial license, Linux or WSL 2 with QEMU, KVM and libvirt's `default` network, and Rust via rustup with the `nightly-2026-12-10` toolchain and its `rust-src` component. Why a pinned nightly: upstream Rust's QNX 8.0 target, `x86_64-pc-qnx`, is tier 3, so the standard library is built from source ([DECISIONS D19](DECISIONS.md)).

```sh
source ~/qnx800/qnxsdp-env.sh       # or, on WSL with a Windows-hosted SDP: export QNX_SDP_WINDOWS=/mnt/c/Users/<you>/qnx800
scripts/vm.sh image                 # build the QNX image with mkqnximage
scripts/vm.sh run                   # boot it under KVM (leave it running)
scripts/qnx-test.sh                 # cross-build the tests, run them on QNX, log to results/
```

| Check | Result on 2026-12-11 | Proof |
|---|---|---|
| Workspace tests on QNX OS 8.0 x86_64 in QEMU | 179 passed, 0 failed (same tests as the host) | [results/qnx-tests-x86_64.log](results/qnx-tests-x86_64.log) |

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
