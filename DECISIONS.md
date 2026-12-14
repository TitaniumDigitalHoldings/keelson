# DECISIONS

Every design choice in this repository, with the tradeoff and why we took it. Newest decisions are added at the end. If code and this file disagree, the code is wrong until this file is updated.

## D1. What this project is, and what it is not

**Decision.** This is the automotive update-security layer: an Uptane client that decides whether an update may be installed at all. It is meant to sit in front of an A/B updater, not to replace one.

**Why.** QNX already promotes Northern.tech's Mender for A/B updates with automatic rollback (QNX blog posts of 2026-08-14 and 2026-11-24). Mender answers "how do I swap images safely". Uptane answers a different question: "how does the car know this image is the one the carmaker meant for this exact ECU, even if the update server or one signing key has been stolen". The two are complementary. We do not claim QNX lacks secure updates.

**Tradeoff.** Our own A/B and rollback layer on QNX (boot images, SLM, secpol) still has to exist for the demo, but it is presented as the reference integration point, not as the product.

## D2. TUF approach: write the TUF checks ourselves

The brief asked us to choose between the `tuf` crate (rust-tuf), the `tough` crate, or writing the TUF checks directly. We read each crate's current `Cargo.toml` and crates.io record on 2026-12-10.

| Option | Facts checked 2026-12-10 | Fit for this project |
|---|---|---|
| `tuf` (rust-tuf) | Latest on crates.io is `0.3.0-beta14` (2025-10-20); the develop branch is `0.3.0-beta15`, edition 2024, `rust-version = 1.88.0`. Depends on `ring 0.17`, `chrono`, `futures-io`, `futures-util`, `http`, `url`, `tempfile`. Apache-2.0 or MIT. | Beta for years. `ring` is on the brief's avoid list for the first QNX build, and the develop branch needs Rust 1.88, newer than the 1.85.1 QNX ships. It models one TUF repository; Uptane's Director rules (no delegations, ECU and hardware ID checks, two-repository agreement) would still be ours to write. |
| `tough` (AWS) | `0.24.1` (2026-12-08). `aws-lc-rs`, `rustls` and `tokio` are required dependencies; `reqwest` behind a feature. Async API. MIT or Apache-2.0. | Mature and well used (Bottlerocket), but `aws-lc` and `tokio` are both on the brief's avoid list, and `aws-lc` needs a C and assembly build for the QNX target. Also a single-repository client. |
| Direct checks | Our own code over `serde_json`, `ed25519-dalek` and `sha2`. | Short dependency chain with no C code, no async runtime and no randomness; builds with Rust 1.85; the checks map one to one onto Uptane 2.1.0 section 5.4.4, which is what judges and reviewers will compare against. |

**Decision.** Write the TUF and Uptane checks directly, on vetted crates for the cryptography only.

**Tradeoff.** We own security-critical code that a library would otherwise own. We pay for that with: one test per check, negative tests for every attack class, fuzzing of the parsers (phase 2), interop tests against metadata produced by aktualizr's `uptane-generator` (phase 2), and an independent review and red team before submission (BRIEF section 5).

## D3. Cryptography: Ed25519 and SHA-256 / SHA-512 only

**Decision.** Signatures are Ed25519, verified with `ed25519-dalek` in strict mode. Hashes are SHA-256 and SHA-512 from `sha2`. Any other key type, signature scheme or hash algorithm is rejected (RULEBOOK S5).

**Why.** Both crates are pure Rust, widely used, permissively licensed, and their current releases build with Rust 1.85 (`ed25519-dalek 3.0.0`: rust-version 1.85; `sha2 0.11.0`: rust-version 1.85). Strict verification rejects the weak-key and malleable-signature edge cases that plain Ed25519 verification lets through.

**Tradeoff.** No RSA. aktualizr can sign with RSA-PSS; our interop tests will generate Ed25519 repositories. A carmaker that signs with RSA would need that scheme added.

## D4. Canonical JSON: our own encoder, byte exact

**Decision.** Signatures are checked over the OLPC canonical JSON form of the `signed` object (the form TUF and aktualizr sign), produced by a small encoder in this crate.

**Why not `olpc-cjson`.** We read its source (version 0.1.4): it converts every string to Unicode NFC while encoding. Two different strings can then produce the same signed bytes, so the value we act on could differ from the value that was signed. Our encoder is byte exact: it writes strings as they are, escapes only `"` and `\`, sorts object keys, and refuses floating point numbers. A signer that normalized differently simply fails verification, which fails closed.

**Tradeoff.** About sixty lines of our own code with their own tests, instead of a dependency.

## D5. Metadata parsing without derive macros

**Decision.** Metadata is parsed into `serde_json::Value` and then read field by field by hand-written code that checks every type and range.

**Why.** Exact control over what is accepted (for example, versions must be whole numbers of at least 1, no floats, no missing fields), precise error messages for the demo's refusal reasons, and no serde derive code. (Correction: `curve25519-dalek` still brings a small proc-macro crate and `syn` into the build, so this does not remove proc macros entirely; it keeps our own parsing free of them.)

**Tradeoff.** More code than `#[derive(Deserialize)]`. Each field check is covered by a test.

## D6. The core does no I/O, reads no clock, and needs no randomness

**Decision.** `uptane-core` gets metadata through a `Fetcher` trait the caller implements, and gets the current time as an argument. It never opens a file or socket, never reads the system clock, and never needs random numbers (verification is deterministic).

**Why.** Uptane section 5.4 requires a secure source of time; where that time comes from is the platform's job, not the parser's. Keeping I/O out of the core makes every test deterministic, makes the same crate run unchanged on the host and on QNX, and means the core never touches the `getrandom` problem in D10.

**Tradeoff.** The caller has to supply the transport and the time source. On QNX that is the job of the updater daemon (phase 2). The caller must also make sure its time never goes backwards between cycles (keep the latest time it trusted), or a stale clock would reopen the freeze window; the core cannot see that.

## D7. Signature thresholds count distinct keys; key IDs are not recomputed

**Decision.** A role's threshold is met only by valid signatures from distinct public keys listed for that role. We do not recompute key IDs from key material.

**Why.** Counting signature entries or key IDs lets one key be counted twice (a known class of TUF client bug). Recomputing key IDs would break interop: we read aktualizr's source (`crypto.cc`, `PublicKey::KeyId`) and it hashes the key string, not the key object as the TUF spec does. Counting distinct key bytes is correct under both schemes.

## D8. Accepting aktualizr's metadata format

**Decision.** Besides the TUF spec's hex signatures and lowercase `ed25519` key type, we accept what aktualizr writes, which we confirmed in its source (`src/libaktualizr/crypto/crypto.cc`, `src/libaktualizr/uptane/tuf.cc`, master branch, read 2026-12-10): base64 signatures, key type `ED25519` (compared case-insensitively), and custom target fields `ecuIdentifiers` (ECU serial to `hardwareId`) on the Director and `hardwareIds` on the Image repository. A 64-byte Ed25519 signature is 128 characters in hex and 88 in base64, so the two encodings cannot be confused.

**Release counter.** Uptane says both repositories SHOULD carry a release counter; aktualizr does not. We read `releaseCounter` when present and treat a missing one as 0, so the counter can never go down silently.

**Vehicle identifier.** Uptane 5.2.3.1 requires Director Targets metadata that lists no images to carry a vehicle identifier, so it cannot be replayed to another car. We read it from a top-level `custom.vehicleIdentifier` field in the Director's Targets metadata. This name is ours; the standard does not fix one.

**Delegation paths.** Delegation path patterns support `*` (any run of characters except `/`) and `?` (one character except `/`), as the TUF spec describes. aktualizr matches with `fnmatch` without the path flag, where `*` also crosses `/`. The two rules can disagree about which delegation applies, and that can move trust, not just refuse: with a terminating role for `ecu/*` listed before a role for `ecu/sub/*`, aktualizr would stop at the first role for `ecu/sub/dash.img`, while this client skips it and asks the second. Delegation patterns must therefore be written for the TUF rule; a repository built for aktualizr's rule should not use `*` where it means to cross `/`. (An earlier version of this entry claimed our rule always fails closed; the independent review showed the case above.)

**Terminating delegations.** We follow Uptane 5.4.4.7 in its literal order: a file reached through a terminating delegation that does not list the image ends the search, without following that file's own delegations (step 3 comes before step 4). TUF clients search the terminating role's delegations first. For a carmaker the difference matters only when a terminating role delegates further.

**Not supported, rejected on sight:** multi-role delegations (Uptane 5.4.4.8), hashed-bin delegations (`path_hash_prefixes`), encrypted images. Each would be added with its own tests if a demo scenario needs it.

## D9. Stored metadata, early stops, and what survives a failed cycle

**Reuse instead of stopping.** When the new Timestamp shows the Snapshot has not changed (full verification steps 4 and 8), we reuse the stored Snapshot and Targets and re-run every check on them (signatures against the current keys, versions, expiry), then continue to the "is anything not yet installed" check, instead of stopping outright. The standard's early stop is an optimization; stopping would mean an image that was approved but failed to install (power loss, say) is never retried until the Director publishes new metadata. Re-verifying stored metadata is never weaker.

**Verified files are kept as soon as they pass.** Each metadata file becomes trusted the moment it passes its own checks, as TUF clients do. A failure later in the same cycle does not undo it. Two consequences: a long chain of Root rotations completes over several cycles, each capped by `Limits::root_rotations`; and a Director version that was fully verified can never be replayed down, even if the Image repository step then failed.

**Release counter floor.** Per ECU, the client keeps the highest release counter that passed full verification against both repositories, and the counter of the installed image. A new image below either is refused. Only a fully verified approval or a recorded install raises the floor, so a compromised Director alone can neither lower it nor inflate it to block real updates (Uptane 5.2.3.1.1). The floor lives in memory for now; it is persisted with the trusted metadata in phase 2.

**Step 10 covers every listed image.** When anything is new, every image the Director lists is checked against the Image repository, including images already installed.

**History.** The first version kept nothing from a failed cycle and took the counter floor from the previous Director metadata. The independent review on 2026-12-10 showed that this could block updates forever after 33 Root rotations, let a verified Director version be replayed down, and let a compromised Director alone move the floor. All three are fixed and have tests.

## D10. Randomness on QNX: no `getrandom` in the core

**Decision.** The verification core needs no randomness (D6). Keys for the demo repositories are generated on the host. The one place the vehicle needs secret material, the ECU key that signs version reports, is provisioned from the host or, if generated on the vehicle, read from `/dev/urandom` directly.

**Why.** The `getrandom` crate's QNX 8 support was merged upstream on 2026-11-26 but, per the qnx-ports maintainer on 2026-12-09, was not yet released. Crypto crates that pull in `getrandom` with default features may not build for QNX until it is. We build `ed25519-dalek` without its `rand_core` feature, so `getrandom` is not in our dependency tree: `cargo tree` showed no `getrandom` or `rand_core` on 2026-12-10, and `deny.toml` now bans `getrandom` so it cannot creep in unnoticed.

**If that changes.** Follow the qnx-ports pattern: a named `[patch.crates-io]` entry pointing at the upstream commit, recorded here with the upstream PR number.

## D11. Toolchain: Rust 1.85, locked, MSRV-aware resolution

**Decision.** `rust-version = "1.85"`, Cargo resolver 3 (which picks dependency versions that build on that Rust), `Cargo.lock` committed, every build and test with `--locked`. Tests run on the newest stable and on 1.85.1.

**Why.** QNX SDP 8.0.3 ships rustc 1.85.1 for `x86_64-pc-nto-qnx800` and `aarch64-unknown-nto-qnx800`; judges should be able to rebuild with what QNX ships. qnx-ports also merged a QNX-hosted Rust 1.99.1 package on 2026-12-03; staying at 1.85 keeps both options open. Some current crate releases already need newer Rust (for example `sha2 0.11.1` and later need 1.88), so without MSRV-aware resolution the build would silently drift past what QNX ships.

**Tradeoff.** We may be held on an older patch release of a dependency. `cargo audit` on every change tells us if that ever matters.

## D12. QNX toolchain traps, recorded before we hit them

From BRIEF section 2 and the judges dossier:

1. Upstream Rust renamed the QNX targets in July 2026 (`x86_64-pc-qnx` style names). QNX's shipped toolchain uses `x86_64-pc-nto-qnx800` and `aarch64-unknown-nto-qnx800`. Use the QNX names with the QNX toolchain.
2. Pin `libc` to 0.2.186 for the QNX build (BRIEF).
3. Commit `Cargo.lock`; fetch with `--locked` (and offline on the build host where possible).
4. Avoid `tokio`, `reqwest`, `aws-lc` and `ring` for the first QNX build.
5. `getrandom` QNX 8 support is unreleased (D10).
6. Patches for QNX go in `[patch.crates-io]` with the upstream PR they are waiting on, the way qnx-ports carries `target-lexicon` and `getrandom`.
7. `sha2` and `curve25519-dalek` use the `cpufeatures` crate for CPU feature detection; check that it builds for `aarch64-unknown-nto-qnx800` before relying on aarch64 (phase 2).
8. Build both x86_64 and aarch64 where possible (an open-source judge asks for both); aarch64 runs in aarch64 QEMU, still no physical hardware.

## D13. What we never publish

Timings or functional evaluations of QNX itself, and any QNX versus other operating system comparison, are barred by the QNX licence terms (ruling by QNX Developer Relations on the Devpost forum, read via the judges dossier). We may publish measurements of our own code, and we may show SLM restarting a process and a security policy refusing access.

## D14. Host build environment

**Decision.** Develop and test the Rust core in WSL Ubuntu 24.04 on the development laptop, with rustup installed there on 2026-12-10 (stable 1.100.1 and 1.85.1). The repository lives on the Windows side, outside any synced folder, where both WSL and Windows programs reach it. Since 2026-12-14 the QNX build runs cargo on Windows, with QNX's Rust package (D19).

**Why.** WSL Ubuntu 24.04 is where QEMU and the `virbr0` bridge for the QNX guest already live, `cargo fuzz` needs Linux, and Rust was not installed anywhere on the machine.

## D15. License: Apache-2.0

**Decision.** Apache-2.0: OSI approved, permissive, and includes an explicit patent grant, which matters in automotive. Proposed in phase 1 and confirmed by the owner on 2026-12-11. `LICENSE` is the full license text, copied unchanged from the copy Ubuntu ships in `/usr/share/common-licenses/Apache-2.0` rather than retyped, so code hosts can detect it; every crate's `license` field says Apache-2.0.

## D16. Default limits

Root 512 KiB, Timestamp 16 KiB, Snapshot 2 MiB, any Targets file 5 MiB, 32 new Root versions per cycle, 32 delegated roles per image search. These are generous for a demo fleet and small enough that a hostile server cannot exhaust a vehicle's memory. When a Timestamp or Snapshot lists a file's length, that length becomes the limit for the file. Every limit is a field of `Limits` the integrator can change.

## D17. Known limits of this version

From the independent review of 2026-12-10, accepted for now and written down so nobody mistakes them for features:

1. ~~The trusted metadata and the release-counter floors live in memory.~~ Resolved by D26 (2026-12-11): they are saved and restored across restarts.
2. If the Director's online Targets key were stolen and used to publish a very high Targets version, rotating that key does not reset the stored version; the Director must keep publishing above it. This follows from Uptane 5.4.4.6 step 4 and TUF, which reset only Timestamp and Snapshot on rotation.
3. The time the caller passes in is trusted as given (D6).
4. Interop with metadata produced by aktualizr's `uptane-generator` is designed for (D8) but not yet tested against real generator output; that is phase 2.

## D18. The QNX target: an image we build with mkqnximage, booted in QEMU under KVM in WSL

**Decision.** The target is a QNX OS 8.0 x86_64 image built with the SDP's QNX Image Builder (`mkqnximage`) by `scripts/vm.sh image`, and booted by `scripts/vm.sh run` in QEMU 8.2 with KVM in WSL Ubuntu 24.04, on the libvirt bridge `virbr0`.

**Why not the QEMU quick start package.** `mkqnximage` comes with SDP 8.0, builds an image from the SDP's own target files in about a minute, and has options for exactly the QNX features this project uses: security policies (`--secpol`, `--policy`), SLM start-up (`--slm`), Valgrind (`--valgrind`), and snippets for boot customization. The quick start package is a prebuilt image of about 2.5 GB in three parts (version 0.5.0 in the Software Center listing, read 2026-12-11), and installing it needs another Software Center session.

**Static address.** The guest uses 192.168.122.20, not DHCP. WSL 2 stops a distribution about a minute after its last `wsl.exe` session ends; that kills libvirt's DHCP server while `virbr0`, which lives in the WSL virtual machine, survives. With a static address the guest does not depend on DHCP. For the same reason `vm.sh run` keeps QEMU in the foreground: the session that starts it keeps the distribution alive.

**Tradeoff.** The image is ours, not QNX's reference image, so anyone reproducing our results rebuilds it with `scripts/vm.sh image`.

## D19. Rust for QNX: QNX's own Rust package, with cargo on the SDP's host

**Decision.** Everything in Rust that runs on QNX is compiled by QNX's own compiler: the package "QNX SDP 8.0 Tools - Rust toolchain (Windows 64-bit)", `com.qnx.qnx800.host.win.x86_64.rust` version 0.0.1.00019T202507091119L ("8.0 Build 19", July 9, 2025), installed through the QNX Software Center on 2026-12-14. It holds rustc 1.85.1-dev (LLVM 19.1.7) with a prebuilt standard library for `x86_64-pc-nto-qnx800`, `aarch64-unknown-nto-qnx800` and the Windows host, and no cargo. The target is `x86_64-pc-nto-qnx800` (D12 item 1).

**How QNX says to drive it.** QNX's reference page for rustc ("rust (host)" in the QNX OS 8.0 utilities reference, https://www.qnx.com/developers/docs/8.0/com.qnx.doc.neutrino.utilities/topic/r/rust-host.html) says to run it through `cargo build`, after linking it into rustup as a custom toolchain (rustup's "Custom toolchains", https://rust-lang.github.io/rustup/concepts/toolchains.html). So, once, on the host the SDP is installed for: `rustup toolchain link qnx800 <SDP>\host\win64\x86_64\usr`; the build then runs `cargo +qnx800 ... --target x86_64-pc-nto-qnx800`. rustup runs a custom toolchain that has no cargo with the cargo of an installed release channel (nightly, then beta, then stable). Here that is stable 1.100.1's cargo, from rustup 1.29.3, installed on Windows on 2026-12-14 with the minimal profile. The linker is the SDP's `qcc` with `-Vgcc_ntox86_64_cxx`, which QNX's target names. `scripts/qnx-cargo.sh --versions` prints the compiler, its package and the cargo at the head of `results/qnx-tests-x86_64.log`.

**Why the Rust build runs on Windows.** The package is a Windows program, so cargo runs on Windows too. Build scripts and procedural macros are compiled by QNX's rustc for its own host, `x86_64-pc-windows-msvc`, linked by the MSVC linker (Visual Studio 2022 Build Tools, MSVC 14.44), and run by cargo. Keeping cargo in WSL would have needed a wrapper rewriting every path cargo passes to `rustc.exe`, and the Windows build scripts would still be handed Linux paths, such as `OUT_DIR`, that they cannot open; that is not sound. So in WSL `scripts/qnx-cargo.sh` runs cargo on Windows through `cmd.exe` after the SDP's `qnxsdp-env.bat`, the way `scripts/vm.sh` runs `mkqnximage`. Its output goes to `target/qnx`, so the Windows and the Linux cargo never share a target directory. Everything else stays in WSL: QEMU, ssh to the target, the C builds through `scripts/qcc-wsl.sh`, and the host checks.

**The 32 KiB command line.** `qcc.exe` hands every object file to `ld` on one Windows command line, which is limited to 32 KiB, and a response file does not help because qcc expands it. A debug test build with 256 codegen units overflows it: with QNX's package a test binary of 161 object files fails with qcc's "spawn of ... ld failed: No such file or directory" (with the earlier toolchain, "Invalid argument"). Windows-hosted builds therefore turn off incremental compilation and use 16 codegen units.

**What does not change.** The source is the same for every target; nothing in it depends on the target's name (QNX's target reports `target_os = "nto"`, upstream's renamed one `"qnx"`). The minimum Rust version stays 1.85, which is QNX's compiler, and the host tests still run on upstream 1.85.1 and stable in WSL (D11).

**What changed with it.** `keelsond` links the libraries QNX's rustc reports for the static library: `-lgcc_s -lc -lm -lsocket -lregex`. QNX's standard library carries Rust's legacy symbol names, with a hash suffix, so the two Valgrind suppressions for the padding std leaves in a socket timeout (`qnx/valgrind/keelsond.supp`) now match both manglings; without that, Memcheck reported the same padding again (28 errors from those 2 places, none in this repository's code).

**Tradeoff.** Cargo 1.100.1 is newer than the compiler it drives. That is what rustup picks for a custom toolchain and what QNX's instructions lead to, and the build and every target test pass with it. If a later cargo passed a flag that rustc 1.85.1 does not know, the build would fail, not change silently. With a Linux-hosted SDP the same commands apply to its Linux package (`host/linux/x86_64/usr`); that path was not run here.

**Before 2026-12-14.** The package was not installed, so the QNX build used upstream nightly Rust (`nightly-2026-12-10`) with `-Zbuild-std` and upstream's tier 3 target `x86_64-pc-qnx`, run in WSL with rustc's paths translated for `qcc.exe`. After the switch every log in `results/` was recorded again from one commit. Upstream nightly remains only for Miri and `cargo fuzz` on the host (RULEBOOK section 6); nothing built with it runs on QNX.

## D20. Demo repositories: `keelson-repo`, with the shortcuts a demo takes

**Decision.** The host crate `keelson-repo` signs the Director and Image repositories for the demo and for the updater's tests: Ed25519 keys, Root, Targets, Snapshot and Timestamp metadata over canonical JSON, written to disk for a static web server.

**Where it departs from the deployment guide (RULEBOOK U8).** Every role has one key and a threshold of 1, and the Root keys live on the same host as the online keys, stored unencrypted in the demo's output folder. A carmaker keeps Root keys offline with a higher threshold. Keys come from `/dev/urandom` read directly (RULEBOOK S7), so `getrandom` stays out of the build (D10).

**Why a separate crate from the core's test kit.** The core's tests keep their own small kit so that they never depend on the demo tooling they are meant to check. The two overlap by a few helpers (signing, target entries).

## D21. The demo timeline: every step generated at once, played in order

**Decision.** `keelson-repo demo` writes the vehicle's factory provisioning and ten numbered steps, each a complete Director and Image repository as a server would publish it at that point: the factory state, a genuine update to v2, six attacks (rollback, freeze, mix-and-match, endless data, a compromised Director, a tampered image on a mirror), a genuine but broken update to v3, and the fix, v4. A static web server serves whichever step the `live` link points at.

**Why in order.** The vehicle remembers the newest metadata it trusted (D9), so each step is signed knowing what the car has seen before it. Played out of order, steps can be refused for a different reason than the one they demonstrate.

**What each attack is allowed to use.** Only what a real attacker in that position could have: replays of files the repositories really signed (rollback, mix-and-match), files from a mirror (tampered image, endless data), and for the compromised Director, the Director's own keys. The freeze step is metadata whose expiry date has passed; it is generated with an expiry in the past to stand for an old file whose validity ran out.

**Payloads.** The images are short shell scripts in `demo/dashboard/`, so anyone can read what each version does. The updater treats them as opaque bytes, exactly as it would a binary. The tampered v3 is cut to the same length as the real one, so only the hash check can catch it.

## D22. Transport: plain HTTP through our own small client

**Decision.** The vehicle fetches metadata and images with a small HTTP/1.1 client in `crates/updater/src/http.rs`: `GET` only, one request per connection, no chunked encoding, headers capped at 16 KiB, the body cut off at the caller's limit, a timeout on every socket operation and a deadline on the whole request.

**Why plain HTTP is safe here.** Uptane does not rely on the transport: every metadata file is checked against signatures and every image against its signed length and hashes before it is used. TLS would add privacy and server authentication, not update integrity.

**Why not a crate.** A TLS stack in Rust means `rustls` with `ring` or `aws-lc`, both kept out of the first QNX build (D12), or QNX's OpenSSL 3 through C bindings, which puts C code in the network path. HTTP client crates (`ureq`, `reqwest`) bring one of those or `tokio`. About 200 lines of our own, with tests, is the smaller thing to review.

**Limits.** No confidentiality: someone on the network can see which images the car downloads. One deadline (ten times the socket timeout) covers each request from connecting to the last byte, which is the defence against slow retrieval; an update check makes several requests, each with its own deadline. Production would add TLS, for example with QNX's OpenSSL, to keep the vehicle's identity and inventory off the wire.

## D23. Install, trial and automatic rollback

**Decision.** The updater keeps two slot files, `slot-a` and `slot-b`, in its state directory (`/data/keelson` on the car), and a symbolic link `current` to the one that runs. The service runs `current` under QNX's System Launch and Monitor (SLM), through a small launcher (D25). An approved image goes into the free slot and is checked while it streams in; then, in this order, the state is saved with the image on trial and the free slot as active, `current` switches to it, and the service is restarted so it runs the new image. The state names the last confirmed image (`installed`) and, separately, the image on trial; a trial never changes `installed`.

**Trial.** The new image must report itself healthy within the trial window (20 seconds in the demo) by writing `healthy` and the slot it was started from (`healthy slot-b`) to `/dev/ota`. A report from any other slot, or before `current` points at the image, confirms nothing, so the previous image cannot confirm one that never ran. Only a confirmed trial records the image as installed, which raises the release-counter floor (`Client::record_installed_image`). The window is measured on the monotonic clock from the first tick after the switch, so download time and clock changes never count against it; after a restart it starts again. If it passes first, the updater saves the state with the installed image's slot as active and the failed image's hashes remembered, so it is never installed again, then switches `current` back and restarts the service. While the trial runs, a crashing image is run again every two seconds, so the car is never without the service for long.

**Crash safety.** The state is saved before every switch of `current`, and the state is the one to follow: when the agent starts, and at every tick, it points `current` at the slot the state names if the two differ. A switch cut short by a power loss is completed at the next start, and because the service may already have started from the old link, the first tick then restarts it; a switch back that fails is retried at the next tick. One image gets at most three trial windows, counted in the state before each starts, so restarts of the agent or the car during a trial cannot postpone its end forever. The verified metadata is saved with the state (D26). Each of these is an end-to-end test in `crates/updater/tests/agent.rs`, including a power loss during a trial followed by a rollback and a replay of older metadata.

**Time.** The updater checks expiry against the system clock, but never against a time earlier than the latest it has trusted (`trusted_time`, saved in the state), so setting the clock back, even across a restart, cannot revive expired metadata (D6; `a_clock_set_back_cannot_revive_expired_metadata`). The other side of that choice: a clock that once jumps far forward keeps the updater at that time until it is reprovisioned, which is why production needs a secure time source (STANDARDS-MAP A4).

**Limits.** "Healthy" means the new software said so. A production system would add a functional self-test or a watchdog, report the failed image to the Director in its version manifest, and include power-state preconditions (UN R156 7.2.2.1.2).

## D24. `/dev/ota`: a QNX resource manager in C over the Rust agent

**Decision.** The agent runs on the car as `keelsond`, a QNX resource manager that owns the path `/dev/ota` (`qnx/keelsond/keelsond.c`, linked with the `keelson-ffi` static library). Reading `/dev/ota` gives the status; writing `check` runs an update check; writing `healthy` and a slot name is the health report of the image on trial. A timer delivers a pulse to keelsond's own channel once a second so the agent can keep `current` in line with its state and end a trial whose window has passed.

**Why a resource manager.** It is QNX's native way to offer a service: any program or shell can use it with `open`, `read` and `write`, with no client library, and the request arrives as a QNX message that carries the sender's credentials. **Why C for this part.** The resource manager framework (`dispatch`, `iofunc`, `resmgr`) is a C API; binding it from Rust would mean unsafe code over a large surface. The C stays small and the update logic stays in safe Rust behind six functions (`unsafe` stays in one crate, RULEBOOK R1).

**Who may do what.** keelsond reads the client's effective user ID from the message (`ConnectClientInfo_r`, into a structure on the stack, so nothing is allocated while a request is handled): only root may ask for a check, and only the service's own user ID may report health. Anyone may read the status. Every value in the status that came from outside has its control characters replaced, so it cannot forge lines of its own.

**Least privilege.** keelsond starts as root only because attaching a path name needs it. Right after `resmgr_attach` and the timer, it drops supplementary groups, switches to its own account (`keelson`, user and group 61), and denies and locks every ability of the root domain with `procmgr_ability`, so it cannot regain them even through a setuid program; the one narrow exception is D25. It refuses to start if the service's account is the same as its own. It then opens the agent, reads its state and reaches the network as an ordinary user. Its trust anchors (the configuration and both factory Root files) live in `/system/etc/keelson`, owned by root and read-only to it, so even a compromised agent cannot replace its Root keys or its repository addresses: every Root it saves must chain back to these through the rotation checks (D26). What it could still do is delete its saved state, which sends it back to the factory Roots; tamper-resistant storage would close that (D26).

**Tradeoff.** keelsond is single-threaded: while a check runs, other requests to `/dev/ota` wait, for at most the HTTP deadline of each request the check makes (D22). The status text is refreshed when a reader starts at offset 0; it is short, so a reader normally gets it in one read.

## D25. Restarting the service without root

**The problem.** SLM's command path `/dev/slm` accepts commands only from user ID 0 (QNX's `slmctl` documentation), so the agent, which gives up root (D24), cannot ask SLM to restart a component. Killing the service and letting SLM repair it does not hold up either: SLM allows two recoveries per minute by default (its `-R` option) and then marks the component inactive, so a demo that updates twice and rolls back once would leave the car without the service.

**Decision.** SLM runs the service through `/system/bin/keelson-launch` (`qnx/image/keelson-launch`), a short shell script in the base system that is never updated over the air. It writes its process ID to `/data/dashboard/launcher.pid`, runs the image `current` points at in a process group of its own (shell job control), tells it the slot in `KEELSON_SLOT`, and runs it again whenever it ends: at once after a SIGHUP, or after two seconds when the image exits by itself, so a broken image cannot spin. On SIGHUP it stops the image's whole process group with SIGTERM, and with SIGKILL two seconds later if anything in it ignores or handles SIGTERM; a second SIGHUP while a stop is under way changes nothing. Whenever an image ends, stopped or by itself, the launcher also stops anything the image started that is still in its group, and starts nothing new until the group is empty. So an image that traps signals, or a process it started, cannot keep running beside the next image unless it moves itself to another process group (the accepted limit below). The launcher refuses to run in a shell without job control, where none of this would work: QNX's `sh` keeps job control without a terminal, Linux's `dash` does not. `scripts/qnx-launcher-check.sh` proves both cases on the target (`results/qnx-launcher-check.log`). SLM keeps the launcher itself alive and restarts it if it ever dies. To restart the service, the agent sends SIGHUP, as the service's account, to the one process named in the PID file, which must hold a plain process ID other than 0 (`ServiceAccount` in `crates/updater/src/agent.rs`; tests `agent::tests::refuses_a_pid_file_that_does_not_name_one_process` and `sends_sighup_to_the_process_the_pid_file_names`). The PID file may still name the previous boot's launcher when the first tick restarts the service; the launcher writes its ID before it reads `current`, so one started from the old link always gets the signal, and one started later reads the new link anyway.

**The only privilege the agent keeps.** Before giving up root, keelsond grants itself the `setuid` and `setgid` abilities restricted by subrange to exactly the service's user and group ID, and locks them (`procmgr_ability`). It can become the service's account to signal it, and no other account; every root-domain ability stays denied and locked. An earlier version signalled every process of the account with `kill -1`. In a development image with QNX's policy generator, which grants abilities on demand so it can record them, that reached every process on the system; signalling one named process does not depend on what the account may signal.

**Tradeoff.** The launcher, not SLM, reruns a crashing image, at a fixed two-second pace. SLM's role is to keep the launcher running and to start it in the right order after keelsond. A production system would rather run the agent with a security policy type that SLM trusts, or have SLM expose a narrower control interface.

**Accepted limit: a compromised image can stall its own restart.** The launcher and the image run as the same account, and the PID file sits in that account's directory (the second re-check of the independent review, D27). Code running inside an image can therefore defeat the restart: write its own ID into the PID file so the agent's SIGHUP reaches it instead of the launcher, stop the launcher with SIGSTOP, or move to another process group. The agent then records a restart that did not happen; a trial ends in a rollback that leaves that image running, and later updates never start. Uptane keeps an attacker from installing software; this case starts from an attacker who already runs code inside an approved image, for example through a flaw in it. Closing it needs a supervisor in a different account or security type from the images it runs, such as SLM with a restart interface a non-root agent may use, or a launcher type that the security policy allows to start images under another account. That is not built here; the README lists it under Limitations.

## D26. What the vehicle keeps across restarts

**Decision.** `Client::saved_state` returns, for each repository, the latest verified Root, Timestamp, Snapshot and top-level Targets, and the release-counter floors; `Client::restore` rebuilds a client from them. The updater saves them after every check and restores them when it starts.

**Why.** Uptane and TUF check each new file against the newest one already trusted. A client that started again from its factory Root after every restart would accept keys that were rotated out, and metadata versions could go backwards at every ignition cycle. The independent review of 2026-12-11 proved the first of these against the updater; `restart::keys_rotated_out_stay_out_after_a_restart` now shows a client restarted from the factory Root accepting the old key and the restored client refusing it.

**What is checked on restore.** The client starts again from the provisioned Root files, which on the car are root-owned and read-only (D24), and applies every saved Root in order with the same checks as a rotation during an update: signed by a threshold of the previous Root's keys and of its own, exactly the next version. A saved file therefore cannot bring in keys that the Root keys never signed. Each other saved file must be signed by a threshold of the keys the resulting Root lists for its role. Expiry is not checked then: the next update checks everything again, and an expired file still stops versions from going backwards. Delegated Targets are not saved: the Snapshot lists their versions, so they cannot be rolled back, and they are fetched again when needed.

**Trust in storage.** Whoever can write the agent's state directory cannot plant keys (tested in the core and end to end), but could delete or replace the saved files with older genuine ones, which lets metadata versions go back to what those files hold. Production would keep the saved state in tamper-resistant storage and the release floors in a hardware monotonic counter (STANDARDS-MAP A3).

## D27. The independent review of the vehicle side, 2026-12-11

A reviewer who had not written the code read the updater, the C interface, keelsond, the image files and the scripts against RULEBOOK.md, and proved most findings with probe tests. What it found and what changed:

| Finding | Severity | Change | Proof now |
|---|---|---|---|
| A restart forgot Root rotation, so revoked keys worked again | high | Verified metadata saved and restored (D26) | `restart::keys_rotated_out_stay_out_after_a_restart` |
| A power loss during a trial, then a rollback, let older software back in | high | `installed` never changes during a trial (D23) | `a_rollback_after_a_power_loss_cannot_lower_the_release` |
| The trial clock started before the download | high | Monotonic window from the first tick after the switch (D23) | `time_before_the_first_tick_does_not_count_against_the_trial` |
| One I/O error during rollback lost the trial | medium | State saved first; `current` aligned at every tick (D23) | `a_switch_back_that_fails_is_retried_by_the_next_tick` |
| The previous image could confirm an image that never ran | medium | Health reports name their slot; `current` aligned at start; the first tick restarts a service that may have started from the old link (D23) | `a_switch_cut_short_by_a_power_loss_is_completed_at_the_next_start`, `a_service_started_before_the_link_was_fixed_is_restarted` |
| An image that traps SIGHUP blocked restarts | medium | Launcher stops the image's whole process group with SIGTERM, then SIGKILL, and waits until the group is empty (D25) | `results/qnx-demo-timeline.log`: dashboard v2 handles SIGTERM and is still replaced; `results/qnx-launcher-check.log` |
| The HTTP deadline did not cover connecting and headers | medium | One deadline over the whole request (D22) | `http::tests::a_server_that_drips_its_headers_hits_the_deadline` |
| Unsigned data could forge status lines | low | Control characters replaced in the status | `agent::tests::control_characters_cannot_add_lines_to_the_status` |
| The agent owned its own trust anchors | low | Moved to `/system/etc/keelson`, root-owned (D24); saved Roots must chain back to them (D26) | `restart::a_saved_root_that_does_not_chain_to_the_provisioned_one_is_refused`, `saved_state_cannot_bring_in_keys_the_provisioned_roots_never_signed` |
| Smaller points: a short download called an attack, partial downloads left behind, an empty pattern list accepted, a service account equal to the agent's accepted, seed files readable by all, an allocation per request, documentation that no longer matched | low, nits | Each fixed | `a_download_cut_short_is_not_called_an_attack`, `refuses_a_swapped_image_and_keeps_the_running_one`, and the files named above |

**Re-check, same day.** The reviewer ported its probes to the reworked code and ran them again: H1, H2, H3, M1, M4, L1 and L4 closed. It found M2, M3 and L2 only partly closed (the rows above now describe the complete fixes) and three new problems, all fixed with tests: a service that could start from the old link before the agent fixed it (the first tick now restarts it), a second SIGHUP during a stop (ignored now), and trial windows that started again with every restart of the agent (three at most now). It also found the C checks that RULEBOOK S10 names run nowhere, the README out of date, and no script for the demo build; `demo/build.sh` now records the build, `scripts/c-check.sh`, `scripts/qnx-valgrind.sh` and `scripts/qnx-sanitizers.sh` run the C checks, and the README was rewritten.

**Second re-check, same day.** Closed, with the reviewer's probes: L2 (a planted `trusted.json` is refused), the first-tick restart, the second SIGHUP, the bounded trial windows, and the restart helper's handling of its PID file. Partly closed: M3, because the launcher waited only for the image itself, so a process the image started that handled SIGTERM survived beside the next image; the launcher now waits for the whole group and stops what is left (D25, `results/qnx-launcher-check.log`). New: PID 0 passed the helper's check and made it signal its own group (refused now, with a test), the PID file can be stale from the previous boot (harmless, D25), and a compromised image can stall its own restart (accepted limit, D25). The reviewer also noted that deleting the saved Roots returns trust to the provisioned ones, where rotated-out keys verify again; that takes write access to the agent's state directory, which D26 already treats as trusted like a disk.

## D28. A security policy, generated from the demo and enforced

**Decision.** The demo image enforces a QNX security policy, `qnx/image/keelson.secpol` (mkqnximage `--secpol=secure`). Keelson's two SLM components run as their own types, `keelsond_t` and `dashboard_t`.

**How it was made.** QNX's `secpolgenerate` ran on a development image (`VM_SECPOL=develop VM_POLICY=none scripts/vm.sh image`) while `demo/run-all.sh` played the whole demo. It records every ability, path attachment and channel connection each type uses. The result covers the whole system and is committed as generated, with a header that explains it.

**What it says about Keelson.** `keelsond_t` may attach `/dev/ota` and no other path; once it has dropped root, its only privileged abilities are `setuid:62` and `setgid:62`. That is the design of D24 and D25, observed independently by QNX's own tool. `dashboard_t` has no privileged ability and may connect only to `keelsond_t` (to report health) and to the file system and pipe managers: not to the network.

**What it stops.** Even root logged in over ssh may not signal the service's launcher (`demo/policy-check.sh`, `results/qnx-policy-check.log`). The whole demo runs under enforcement (the demo log's header names the image's policy).

**Limits.** The policy allows what the demo did and refuses everything else, so the test binaries, which open loopback sockets and temporary files the demo never does, run on an image without it (`scripts/qnx-test.sh`). It governs abilities, path attachments and channel connections, not file permissions: root can still write the agent's state files. Production would add QNX's path trust or a read-only, integrity-checked system partition, and a policy reviewed rule by rule rather than generated.

**Found on the way.** On the development image the generator grants abilities on demand, and the agent's first way of restarting the service, `kill -1` as the service's account, reached every process on the system. That is why the agent now signals one process named in a file (D25).

## D29. Interoperability with aktualizr's uptane-generator

**Decision.** The core is tested against repositories written by `uptane-generator`, the repository tool in aktualizr, the Uptane project's own client (https://github.com/uptane/aktualizr, commit e5118a7 of 2025-10-07, MPL-2.0). `scripts/interop-generate.sh` drives the tool through six steps and keeps the metadata a vehicle fetches, byte for byte, in `crates/uptane-core/tests/verification/aktualizr/`; the tool's private keys never leave a temporary directory. `tests/verification/interop.rs` compiles those files in and runs nine tests, so they run on QNX as they are (`results/qnx-tests-x86_64.log`).

| Step | What the tool did | What Keelson does |
|---|---|---|
| 01 | Generated both repositories with Ed25519 keys and assigned dashboard v2 | Approves it; the image matches its length and hashes |
| 02 | Rotated the Root key of both repositories, then assigned v3 | Walks both rotations from the first Root and approves v3 |
| 03 | Added the delegated role `dashboards`, which signs v4 | Finds v4 through the delegation and approves it |
| 04 | On a copy, the Director's own keys assigned v5, which the real Image repository never got | Refuses: arbitrary software |
| 05 | Assigned v4 to the dashboard ECU under the wrong hardware ID | Refuses: arbitrary software (hardware mismatch) |
| 06 | Assigned v2 again without clearing v4 | Refuses: the ECU appears twice |

Three more tests use the generated files as they are: step 01 checked after its 2030 expiry (freeze), step 01 served after step 03 (rollback), and step 03 with step 01's Director Targets (mix-and-match).

**What lined up without changes.** Base64 signatures with `method`, key types written `ED25519`, public keys in upper-case hex, key IDs the tool computes its own way (Keelson treats them as labels), Snapshots that also list `root.json`, `ecuIdentifiers` and `hardwareIds` in the targets' `custom` field, and a Director that publishes Timestamp and Snapshot as Uptane 2 requires. Release counters are not part of aktualizr's format, so they read as 0 (D8).

**What the tests found.** The tool's `addtarget` keeps every earlier assignment unless `emptytargets` runs first, so a plain sequence of updates assigns several images to one ECU. Uptane 5.4.4.6.7 forbids that, and aktualizr's own client refuses it with the same rule (`DirectorRepository::targetsSanityCheck`); so do we (step 06). The script clears assignments before each new one, as aktualizr's own tests do. The tool's `refresh` command takes no expiry from the command line, so expiry is tested by checking at a later time instead of by a re-signed expired file.

**Limits.** Only Ed25519: the tool's default key type is RSA-2048, which Keelson does not verify (D3). The tests cover metadata, not aktualizr's network protocol or its device registration. The build of aktualizr lives outside the repository, in WSL at `/root/interop` (45 MB), and can be deleted; only the script and the generated files are kept.

## D30. Signed version manifests

**Decision.** At the end of every update check the agent signs a vehicle version manifest (Uptane 2.1.0 section 5.4.2.1) and sends it to the Director with `PUT /manifest` (`crates/updater/src/manifest.rs`; `send_manifest` in `agent.rs`). The ECU version report names the ECU, its installed image (filename, length, SHA-256 and SHA-512), the attack the check just refused if any, a report counter, and the latest time the ECU has verified, and is signed with the ECU's own Ed25519 key. The vehicle manifest carries the report with the VIN and the Primary's serial and is signed by the Primary, which in this one-ECU vehicle is the same ECU and key.

**Format.** aktualizr's field names and signature form (`sig` in base64 with `"method": "ed25519"`), read from its `ManifestIssuer` and `SotaUptaneClient::AssembleManifest` at commit e5118a7, so a Director written for aktualizr can read them. Two fields Uptane asks for and aktualizr leaves out are added: `vin` and `trusted_time`. As in aktualizr the counter is a string, and it stands in for the nonce Uptane lists: the counter is saved before each manifest leaves, so none repeats, and the Director refuses a report no newer than the last one it accepted.

**When.** After each check rather than before it, so the report names the attack that check refused and the Director has it for the next cycle. The installed image is the last one confirmed healthy; an image on trial is not reported as installed. Nothing in sending a manifest can fail the check, which is already recorded by then: a manifest whose counter cannot be saved, or that cannot be sent, is noted in the status (`manifest:` on `/dev/ota`), and the next check sends a newer one. Text from outside, such as a refused filename, is cut to 300 characters, as everywhere in the status and the state, so a hostile Director cannot make the report too large to deliver.

**Keys.** `keelson-repo demo` creates the ECU's key with the others. The seed is in `/system/etc/keelson/ecu-key`, readable by the agent's account alone (mode 0400); the Director's record of the public key is `target/demo/director-ecu-keys.json`.

**The Director's side.** `keelson-repo`'s `manifest` module checks the vehicle signature against the Primary's registered key, the VIN, each report's signature against its own ECU's key, that each report names its ECU, and that its counter only goes up. `demo/server.py` keeps each manifest the car sends. `demo/run-step.sh` checks every one that arrives, in order, with `keelson-repo check-manifest` and the last counter it accepted (kept in `target/demo/director-accepted`), so a replayed report is refused. `results/qnx-demo-timeline.log` shows each step's verified report and the attack it names, and ends with the car's first report checked again and refused as a replay.

**Proof.** `manifest::tests` in `keelson-repo` (a registered key, an unregistered key, a report changed after signing, another vehicle, a replayed counter, a hex signature or another method) and in `updater`; the end-to-end tests `each_check_sends_a_signed_manifest_that_names_a_refused_attack`, `the_report_counter_survives_a_restart_of_the_agent` and `a_huge_name_from_a_compromised_director_does_not_bloat_the_report`; and the `PUT` tests in `http.rs`.

**Limits.** The ECU key is a file in the system image, the same for every car built from it; a production ECU keeps a key of its own in a hardware key store. The ECU report names no VIN (as in aktualizr; the Primary's signature binds the VIN), so a Director serving many vehicles keeps a key registry per vehicle; `check_vehicle_manifest` takes one vehicle's. A filename with a control character, which both repositories would have to sign, makes the manifest unreadable as JSON, because canonical JSON writes such characters raw (D4); the Director then refuses it as malformed. The demo's Director checks reports but does not act on them, since its assignments are fixed files, and its server takes unauthenticated reports, keeping at most 1000. Only one ECU reports: a Primary collecting reports from secondary ECUs is not built. There is no retry queue for manifests.

**Independent review, fourth round (2026-12-11).** The reviewer of D27 read the phase 3 commits and found no high or critical problem. Fixed: the demo Director checked only the newest report and without the last accepted counter, so a replayed report passed (medium); refusal text was unbounded, so a hostile Director could make the report too large for the demo server (low); concurrent reports could overwrite each other on the demo server (low); a counter that could not be saved failed the check after the install (nit); D15 said the license text was byte-exact when only its words were (nit). Documented above: a control character in a signed filename, and the per-vehicle key registry. The reviewer found the signature check, the encoder and the codelab sound.
