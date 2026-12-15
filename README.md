# Keelson: secure over-the-air updates for cars on QNX

**Quick Start Guide (PDF):** [docs/QUICK-START-GUIDE.pdf](docs/QUICK-START-GUIDE.pdf), set up and run the demo on QNX OS 8.0, step by step.

A car's update client has one job that matters more than any other: refuse anything the carmaker did not approve for that exact part of that exact car, even when the update server or one of its signing keys has been stolen. Keelson does that on QNX OS 8.0. It implements Uptane, the automotive industry's update-security standard: an update must be approved by both of Uptane's repositories, the Director and the Image repository, so one stolen server or key is not enough. On QNX it refuses six attacks and names each one: rollback, freeze, mix-and-match, endless data, and arbitrary software twice (from stolen Director keys, and from a file swapped on a mirror). It is written in Rust and compiled by QNX's own toolchain, the SDP 8.0 Rust package (rustc 1.85.1 for `x86_64-pc-nto-qnx800`); 203 tests pass on the target. It installs an approved image into the free slot of an A/B pair, and rolls back on its own if the new software does not prove itself healthy. After every check it sends the carmaker a signed report of what it runs and which attack it refused. It runs as a QNX resource manager, `/dev/ota`, under QNX's System Launch and Monitor and an enforced QNX security policy, and its verifier is tested against repositories built by aktualizr's own tool, the Uptane project's reference client.

**For a quick read:** [docs/PROJECT-GUIDE.pdf](docs/PROJECT-GUIDE.pdf), the project in ten pages. **To learn the QNX side by doing it:** the codelab [docs/CODELAB.md](docs/CODELAB.md) (also as [docs/CODELAB.pdf](docs/CODELAB.pdf)), "Confine a QNX 8.0 service with procmgr_ability, SLM and a security policy you record".

## Evidence of QNX use

Everything below ran on **QNX OS 8.0, x86_64, in QEMU 8.2 with KVM** (QNX SDP 8.0 with the 8.0.6 update, installed 2026-12-11; the kernel reports `QNX 8.0.0 2026/10/30`). Each line names the files and the log that proves it.

In the video (2:53; [docs/VIDEO-SCRIPT.md](docs/VIDEO-SCRIPT.md)). It opens (0:00 to 0:07) and closes (2:39 to 2:48) with AI-generated scenes; everything between them runs live on QNX:
- 0:09 an attack refused (the refusal is on screen at 0:14);
- 0:17 the QNX OS 8.0 version (`uname -a` on the car), target and toolchain; 0:25 the agent built for QNX; 0:35 `cat /dev/ota` on the car;
- 0:38 an update installed and confirmed;
- 0:56 to 1:39 six attacks refused;
- 1:39 a live failure and the automatic rollback (`ROLLED BACK` at 2:07);
- 2:10 the security policy refusing root (`Operation not permitted` at 2:12);
- 2:18 the architecture, and at 2:27 the test results on QNX.

| What | QNX technology | Files | Proof |
|---|---|---|---|
| The update agent is a resource manager at `/dev/ota`: `cat` it for status, write `check` to update, the service writes `healthy <slot>` | Resource manager framework (`resmgr_attach`, `iofunc_*`, `dispatch_*`), native message passing, client credentials (`ConnectClientInfo_r`) | `qnx/keelsond/keelsond.c` | `results/qnx-demo-timeline.log` (every step is a write to and a read of `/dev/ota`) |
| A one-second timer drives trial deadlines and keeps the A/B link consistent | Timer delivering a pulse to the resource manager's own channel (`timer_create`, `SIGEV_PULSE_INIT`, `pulse_attach`) | `qnx/keelsond/keelsond.c` (`start_ticks`) | Rollback of the broken v3 in `results/qnx-demo-timeline.log` |
| The agent gives up root right after attaching its path; its only remaining privilege is becoming the service's account | Process manager abilities with subranges (`procmgr_ability`, `PROCMGR_AID_SETUID`/`SETGID`, root domain denied and locked) | `qnx/keelsond/keelsond.c` (`drop_root`), [DECISIONS D24, D25](DECISIONS.md) | `results/qnx-demo-timeline.log`; QNX's policy generator observed exactly these abilities (`qnx/image/keelson.secpol`, type `keelsond_t`) |
| The system starts and supervises the agent and the updatable service | System Launch and Monitor (SLM) components, dependencies, repair, users and security types | `qnx/image/snippets/slm.keelson`, `qnx/image/keelson-launch` | "Times SLM started the service's launcher: 1" at the end of `results/qnx-demo-timeline.log` |
| An enforced security policy: the agent may attach only `/dev/ota`; the service has no privileged ability and no network; even root cannot signal the service | Security policies (`secpolgenerate`, `secpolcompile`, `--secpol=secure`) | `qnx/image/keelson.secpol`, [DECISIONS D28](DECISIONS.md) | `results/qnx-policy-check.log`; the demo log's header reads `image policy: secure` |
| The image itself: accounts, read-only trust anchors in `/system`, the agent's state in `/data`, the A/B slots | Boot and image customization with the QNX Image Builder (`mkqnximage` snippets, `mkifs`, QNX6 file systems) | `qnx/image/snippets/*`, `scripts/vm.sh`, [DECISIONS D18](DECISIONS.md) | `scripts/vm.sh image` builds it; every log above ran on it |
| Rust compiled for QNX by QNX's own compiler and linked with the SDP's toolchain | QNX SDP 8.0's Rust package: rustc 1.85.1 and its standard library for `x86_64-pc-nto-qnx800`, driven by cargo as a custom rustup toolchain; `qcc` from QNX SDP 8.0 | `scripts/qnx-cargo.sh`, `scripts/qnx-build.sh`, [DECISIONS D19](DECISIONS.md) | 203 tests pass on the target, and the log's header names the compiler and its package: `results/qnx-tests-x86_64.log` |
| Memory and undefined-behavior checking on the target | Valgrind 3.17 and the UndefinedBehaviorSanitizer runtime from the SDP | `scripts/qnx-valgrind.sh`, `scripts/qnx-sanitizers.sh` | `results/qnx-valgrind-keelsond.log`: 0 errors, 0 bytes lost; `results/qnx-sanitizers-keelsond.log`: no reports |
| A codelab that teaches the same confinement on a small example of its own | Resource manager, `procmgr_ability`, SLM security types, `secpolgenerate` and an enforced policy | [docs/CODELAB.md](docs/CODELAB.md), `docs/codelab/` | Every step run on QNX: `results/codelab.log` |

## What the demo shows

`demo/run-all.sh` plays ten steps against a fresh car and records them in `results/qnx-demo-timeline.log`:

| Step | What the server does | What the car does |
|---|---|---|
| 00 | Assigns the factory image, dashboard v1 | Up to date |
| 01 | A genuine update, dashboard v2, signed by both repositories | Installs into slot B, switches, v2 reports healthy, installed |
| 02 | Replays the factory metadata (rollback attack) | REFUSED: rollback attack |
| 03 | Serves metadata past its expiry (freeze attack) | REFUSED: freeze attack |
| 04 | Today's Snapshot with an older Targets file (mix-and-match) | REFUSED: mix-and-match attack |
| 05 | A 4 MiB `timestamp.json` (endless data) | REFUSED: endless data attack, after 16 KiB |
| 06 | Stolen Director keys assign an image the Image repository never signed | REFUSED: arbitrary software attack |
| 07 | v3 is approved, but the mirror swaps the file for malware of the same length | REFUSED: hash mismatch, slot untouched |
| 08 | A genuine v3 that crashes on start | Installs, never reports healthy, ROLLED BACK to v2 on its own, never retried |
| 09 | The fix, v4 | Installs and reports healthy |

After every check the car sends the Director a signed version manifest: the image it runs and the attack that check refused, if any. The demo checks each one as the Director would, so the log shows a verified report after every step, naming the attack (DECISIONS D30). Dashboard v2 also ignores SIGTERM, as a careless service might; the log shows the launcher still replacing it. The payloads are short shell scripts in `demo/dashboard/`, so anyone can read what each version does.

## How it is built

```
  host (WSL or Linux)                          QNX OS 8.0 in QEMU
  ------------------------------               ----------------------------------------------
  keelson-repo: signs Director and Image       SLM
  repositories, writes the demo steps            keelsond (type keelsond_t, user 61)
  demo/server.py  --- metadata, images --->        /dev/ota  <-- cat, echo check, echo healthy
                  <-- signed manifest -----        Rust agent (keelson-ffi -> updater -> uptane-core)
  keelson-repo check-manifest (Director)             state.json, trusted.json, slot-a, slot-b, current
                                                 keelson-launch (type dashboard_t, user 62)
                                                   runs /data/keelson/current
```

| Crate or file | What it is |
|---|---|
| `crates/uptane-core` | Uptane 2.1.0 full verification of the Director and Image repositories. No I/O, no clock, no randomness, `#![forbid(unsafe_code)]`. Every refusal names the attack. |
| `crates/updater` | The vehicle side: HTTP client, A/B slots, trial and rollback, saved state, signed version manifests. `#![forbid(unsafe_code)]`. |
| `crates/keelson-ffi` | Six C functions over the agent for the resource manager; the workspace's only `unsafe` code, checked by Miri. |
| `qnx/keelsond/keelsond.c` | The QNX resource manager, about 300 lines of C. |
| `qnx/image/` | Image customization: SLM components, accounts, files, the launcher, the security policy. |
| `crates/keelson-repo` | Host-only: keys, signed repositories, the demo timeline, and the Director's check of version manifests. |
| `crates/uptane-core/tests/verification/aktualizr/` | Repositories written by aktualizr's `uptane-generator`, verified by the core (DECISIONS D29). |
| `docs/codelab/` | The codelab's example: a small confined resource manager. |

Why each piece is built the way it is: [DECISIONS.md](DECISIONS.md). The rules every change is reviewed against: [RULEBOOK.md](RULEBOOK.md). How it lines up with UN R155, UN R156, ISO/SAE 21434, ISO 24089 and Uptane: [STANDARDS-MAP.md](STANDARDS-MAP.md) (designed to align with them; not certified).

## Build and run

**Versions.** QNX SDP 8.0 (8.0.6 update, kernel build 2026/10/30) with the free non-commercial license; target QNX OS 8.0 x86_64 in QEMU; host Linux, or WSL 2 Ubuntu 24.04 with the Windows-hosted SDP. Rust for QNX: the SDP's Rust package (rustc 1.85.1 with its standard library for `x86_64-pc-nto-qnx800`, package version 0.0.1.00019T202507091119L). It has no cargo, so, as QNX's documentation says, it is linked into rustup as a custom toolchain, `qnx800`, and rustup drives it with the cargo of its stable channel (1.100.1). With the Windows-hosted SDP that cargo runs on Windows, which also needs the MSVC build tools for build scripts ([DECISIONS D19](DECISIONS.md)). Rust for the host checks: stable 1.100.1 and 1.85.1, and `nightly-2026-12-10` for Miri and fuzzing only. QEMU with KVM and libvirt's `default` network (`virbr0`, 192.168.122.0/24).

Once, link QNX's Rust package into rustup on the host the SDP is installed for: `rustup toolchain link qnx800 <SDP>\host\win64\x86_64\usr` with rustup for Windows, or `<SDP>/host/linux/x86_64/usr` with a Linux-hosted SDP.

```sh
source ~/qnx800/qnxsdp-env.sh      # or on WSL: export QNX_SDP_WINDOWS=/mnt/c/Users/<you>/qnx800
demo/build.sh                      # keelsond for QNX, the demo repositories, the QNX image
scripts/vm.sh run                  # terminal 1: boot QNX under KVM
demo/serve.sh                      # terminal 2: serve the repositories
demo/run-all.sh                    # terminal 3: play the demo, log to results/
demo/run-step.sh 02-attack-rollback   # or play one step
```

Target tests run on an image without the security policy, which allows only what the demo does: `VM_SECPOL=no VM_POLICY=none scripts/vm.sh image`, boot it, then `scripts/qnx-test.sh`. The codelab runs on a VM of its own: `scripts/codelab-check.sh`. The interop test files are regenerated by `scripts/interop-generate.sh` after building aktualizr's `uptane-generator` (DECISIONS D29).

## Results

| Check | Command | Result | Proof |
|---|---|---|---|
| Format, Clippy (`-D warnings`) on stable 1.100.1 and 1.85.1 | `scripts/check.sh` | pass, 0 warnings | run on every commit |
| Host tests on stable and 1.85.1 | `scripts/check.sh` | 203 passed: uptane-core 148 (57 unit, 91 integration), updater 44 (24 unit, 20 end-to-end over HTTP), keelson-ffi 3, keelson-repo 8 | run on every commit |
| Miri on the only `unsafe` code | `scripts/check.sh` | pass | run on every commit |
| `cargo deny`, `cargo audit` | `scripts/check.sh` | licenses, bans, sources and advisories ok; 0 vulnerabilities in 34 crates | run on every commit |
| Tests on QNX OS 8.0 x86_64, built by QNX's rustc 1.85.1 | `scripts/qnx-test.sh` | 203 passed, 0 failed | [results/qnx-tests-x86_64.log](results/qnx-tests-x86_64.log) |
| Interop with aktualizr's `uptane-generator` | `scripts/interop-generate.sh`, then the tests | 9 tests: the generator's install, Root rotation and delegation approved; its compromised Director, wrong hardware, doubled ECU, expired, older and mixed files refused. Part of the counts above, on the host and on QNX | [DECISIONS D29](DECISIONS.md), [results/qnx-tests-x86_64.log](results/qnx-tests-x86_64.log) |
| The demo, under the enforced policy | `demo/run-all.sh` | 6 attacks refused, broken update rolled back, 2 updates installed; a signed manifest verified after every step | [results/qnx-demo-timeline.log](results/qnx-demo-timeline.log) |
| The policy refuses root | `demo/policy-check.sh` | `Operation not permitted` | [results/qnx-policy-check.log](results/qnx-policy-check.log) |
| keelsond under Valgrind on QNX | `scripts/qnx-valgrind.sh` | 0 errors; 0 bytes definitely, indirectly or possibly lost | [results/qnx-valgrind-keelsond.log](results/qnx-valgrind-keelsond.log) |
| keelsond under UndefinedBehaviorSanitizer on QNX | `scripts/qnx-sanitizers.sh` | no reports while it installs and confirms an update | [results/qnx-sanitizers-keelsond.log](results/qnx-sanitizers-keelsond.log) |
| The launcher leaves nothing of an old image running | `scripts/qnx-launcher-check.sh` | an image's SIGTERM-proof child is stopped when the image exits and when it is replaced | [results/qnx-launcher-check.log](results/qnx-launcher-check.log) |
| C formatting and static analysis | `scripts/c-check.sh` | clang-format, clang-tidy (CERT, bugprone, analyzer) and cppcheck on keelsond and the codelab's example: no findings | run before every C commit |
| The codelab, every step on QNX | `scripts/codelab-check.sh` | the example serves as its own user on both images; under the recorded policy root may not signal it | [results/codelab.log](results/codelab.log) |
| Fuzzing the metadata parsers and canonical JSON | `scripts/fuzz.sh` | no crash in 15 minutes per target: full verification with one metadata file replaced by fuzz input, 324,396 runs; canonical JSON, 5,411,196 runs (at commit 9acb3bc) | [results/fuzz.log](results/fuzz.log) |
| Independent review | a reviewer that did not write the code, four rounds | 3 high, 4 medium and 5 low findings first; three later rounds found some fixes only partly closed and further problems, none above medium. Each is fixed, the code ones with tests, or documented as an accepted limit (below, D25, D30) | [DECISIONS D27](DECISIONS.md) |

## Limitations and scope

- **QEMU only.** Everything ran in QNX OS 8.0 x86_64 under QEMU with KVM. Nothing ran on vehicle hardware or on aarch64.
- **No performance claims.** This project publishes no timings or comparisons of QNX itself; the only measurements are of its own software (test, fuzz and Valgrind counts).
- **Not certified.** It is designed to align with UN R155, UN R156, ISO/SAE 21434, ISO 24089 and Uptane ([STANDARDS-MAP.md](STANDARDS-MAP.md)); certification applies to a carmaker's processes.
- **Demo keys and transport.** One key per role, Root keys online and stored on the host (DECISIONS D20); plain HTTP, which Uptane makes safe for integrity but not for privacy (D22).
- **Health is self-reported.** A new image proves itself by writing `healthy <slot>` to `/dev/ota`; production would add a functional self-test or watchdog (D23).
- **A/B is per service, not per boot image.** The updated service runs from one of two slots with automatic rollback; switching whole boot images is out of scope for this entry.
- **One ECU, one key in the image.** The dashboard ECU is the Primary and the only ECU; reports from secondary ECUs are not collected. Its signing key is a file in the system image, readable by the agent alone; a production ECU keeps a key of its own in hardware (D30).
- **Saved state is trusted like a disk.** Planted keys are refused, but whoever can write the agent's state directory could replay its older genuine files, or delete the saved Roots so that rotated-out keys verify again (D26, D27); production would use tamper-resistant storage.
- **The launcher shares the service's account.** Code running inside an approved image can stall its own restart, for example by stopping the launcher, and so keep later updates from starting. Closing that needs a supervisor in another account or security type, such as SLM with a restart interface a non-root agent may use (D25).
- **The policy is generated, not hand-written.** It allows what the demo did; test binaries need an image without it (D28).
- **Rust toolchain.** QNX's Rust package ships rustc and its standard library but no cargo; the cargo that drives it comes from rustup's stable channel (1.100.1), newer than QNX's rustc 1.85.1, as rustup arranges for a custom toolchain (D19).
- **Review.** The code was reviewed by a separate reviewer that did not write it, in four rounds (D27, D30); no automated red-team tool was run.
- **QNX license.** Built with the free non-commercial QNX SDP 8.0 license; a product would need a commercial license.

## Provenance

What this project builds on. `cargo deny list` prints every crate in the build with its license.

| Source | Author | Version | URL | License | Used for |
|---|---|---|---|---|---|
| QNX SDP 8.0 (compilers, `mkqnximage`, SLM, secpol tools, Valgrind) | BlackBerry QNX | 8.0 with the 8.0.6 update, installed 2026-12-11 | https://www.qnx.com/products/everywhere/ | QNX non-commercial license | Target OS, toolchain, image, tools; nothing from it is in this repository |
| QNX SDP 8.0 Tools - Rust toolchain (Windows 64-bit) | BlackBerry QNX | 0.0.1.00019T202507091119L (rustc 1.85.1-dev, "8.0 Build 19" of July 9, 2025), installed 2026-12-14 | https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/r/rust-host.html | QNX non-commercial license | Compiles all the Rust that runs on QNX, with its standard library; nothing from it is in this repository |
| ed25519-dalek | dalek-cryptography contributors | 3.0.0 | https://github.com/dalek-cryptography/curve25519-dalek | BSD-3-Clause | Ed25519 signatures |
| curve25519-dalek | dalek-cryptography contributors | 5.1.0 | https://github.com/dalek-cryptography/curve25519-dalek | BSD-3-Clause | Curve arithmetic under ed25519-dalek |
| sha2 | RustCrypto developers | 0.11.0 | https://github.com/RustCrypto/hashes | MIT or Apache-2.0 | SHA-256 and SHA-512 |
| serde_json | serde-rs contributors | 1.0.157 | https://github.com/serde-rs/json | MIT or Apache-2.0 | JSON parsing |
| libfuzzer-sys | Rust fuzz project | 0.4 | https://github.com/rust-fuzz/libfuzzer | MIT or Apache-2.0 | Fuzz targets only |
| Rust toolchains | Rust project | stable 1.100.1, 1.85.1, nightly-2026-12-10; rustup 1.29.3 on Windows | https://www.rust-lang.org/ | MIT or Apache-2.0 | Host build, Clippy, Miri, fuzzing; stable's cargo also drives QNX's rustc |
| Visual Studio 2022 Build Tools (MSVC linker) | Microsoft | MSVC 14.44 | https://visualstudio.microsoft.com/downloads/ | Microsoft Visual Studio license terms | Links the build scripts and procedural macros that QNX's Windows-hosted rustc compiles; not distributed here |
| QEMU | QEMU project | 8.2.2 (Ubuntu) | https://www.qemu.org/ | GPL-2.0 | Runs QNX on the host; not distributed here |
| clang-tidy, cppcheck | LLVM project; Cppcheck team | 18.1.3; 2.13.0 | https://clang.llvm.org/extra/clang-tidy/, https://cppcheck.sourceforge.io/ | Apache-2.0 with LLVM exception; GPL-3.0 | C static analysis; not distributed here |
| Uptane Standard for Design and Implementation | Uptane (IEEE-ISTO 6100) | 2.1.0 | https://uptane.org/docs/2.1.0/standard/uptane-standard | Community Specification License 1.0 | The verification procedure |
| Uptane Deployment Best Practices | Uptane | 2.1.0 | https://uptane.org/docs/2.1.0/deployment/best-practices | Apache-2.0 | Key layout, limits, time |
| aktualizr | Uptane project | master, commit e5118a7 (2025-10-07) | https://github.com/uptane/aktualizr | MPL-2.0 | Read to match its metadata and manifest formats; its `uptane-generator`, built outside this repository, wrote the interop test files; no code copied |
| Python | Python Software Foundation | 3.12.3 (Ubuntu) | https://www.python.org/ | PSF-2.0 | `http.server` under the demo server, `demo/server.py`; not distributed here |
| Guides behind the rulebook | Google, SEI CERT, Rust library team | see RULEBOOK.md | see RULEBOOK.md | see RULEBOOK.md | Distilled review and coding rules |

## License

Apache-2.0: see [LICENSE](LICENSE). Why this license: DECISIONS D15.

## AI disclosure

Built with an AI-native process in which every change is reviewed and tested against real use.

The opening and closing scenes and the narration were generated with AI; everything between them is the project running live on QNX.
