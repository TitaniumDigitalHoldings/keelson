# RULEBOOK

The rules every change in this repository is written and reviewed against. They are written in our own words. The guides they come from are listed in the Sources table at the end; nothing here is copied from them. Each rule has an ID so a review comment can point at it ("breaks S3").

This project is a secure update client for cars: it parses data from the network as a privileged process. That is why the security rules are strict and why most of them say "reject" rather than "try to recover".

## 1. How we work

| ID | Rule |
|---|---|
| W1 | One change per commit. The message says what changed and why. No bulk dumps. |
| W2 | Every design choice and its tradeoff goes in `DECISIONS.md` before or with the code that depends on it. If the owner cannot explain a choice, it is not finished. |
| W3 | No filler: no dead code, no commented-out code, no comments that repeat what the code already says, no placeholder functions. Comments explain why, or cite the standard section a check implements. |
| W4 | No invented APIs. Every function we call on a dependency is checked against that crate's source or docs at the version in `Cargo.lock`. |
| W5 | Every claim (README, video, standards map) points to a test or a log. If it is not proven, it is not claimed. |
| W6 | The checks in section 6 run on every change and must pass before the change is committed. |
| W7 | A reviewer who did not write the change reads it against this rulebook before it is called done. |
| W8 | Every outside source (crate, spec, guide, sample) is credited with name, author, version, URL and license. |

## 2. Review checklist

Distilled from Google's engineering practices guide on code review. A reviewer asks these questions of every change:

| ID | Question |
|---|---|
| V1 | Design: does this belong here, and do the pieces fit together and with the rest of the system? |
| V2 | Behavior: does it do what the author meant, including edge cases and failure paths? For this project the failure paths matter more than the happy path. |
| V3 | Complexity: could a new reader understand and safely change it? Is anything built for a need we do not have yet? If so, remove it. |
| V4 | Tests: is there a test that would fail if this code broke? Are the tests themselves simple enough to trust? |
| V5 | Names: does each name say what the thing is, without being a sentence? |
| V6 | Comments: do they explain reasoning, not mechanics? Are any now out of date? |
| V7 | Style and consistency: does it match `rustfmt` and the code around it? Pure reformatting goes in its own commit. |
| V8 | Docs: if build, test, usage or behavior changed, did the docs change in the same commit? |
| V9 | Every line: the reviewer read all of it. Anything unclear is a question, not a guess. |
| V10 | Code health: approve when the change leaves the codebase better than before, even if it is not perfect. Do not approve changes that make it worse. |

## 3. Secure coding

Distilled from the SEI CERT C and C++ secure coding standards, with the principles of MISRA C and AUTOSAR C++14 (paid standards: we follow their ideas and cite them; we do not reproduce their text). CERT rule IDs are given where a rule maps to one. These apply to the Rust core and to the small C resource manager.

| ID | Rule | Origin |
|---|---|---|
| S1 | Treat every byte from the network, a file, a USB stick or a service laptop as hostile until its signature and hashes are verified. | CERT input validation principle |
| S2 | Bound every input before parsing it: byte caps on each metadata file and image, caps on loop counts (root rotations, delegation depth). Unbounded input is the endless data attack. | CERT ARR30-C, STR31-C principle; Uptane 4.3.3 |
| S3 | Integer arithmetic on untrusted values never wraps silently. Use checked operations and fallible conversions; never truncate with a cast. | CERT INT30-C, INT31-C, INT32-C |
| S4 | Every error is handled or returned. No ignored results, no panics on paths that untrusted input can reach. | CERT ERR33-C; MISRA principle that return values are checked |
| S5 | Fail closed. Unknown key types, signature schemes, hash algorithms or features are rejected, never skipped. | CERT and MISRA principle of defined behavior only |
| S6 | No secrets in source. Test keys are fixed seeds that exist only in test code and are never shipped. | CERT MSC41-C |
| S7 | Random numbers come only from the operating system's secure generator. On QNX we read `/dev/urandom` directly until the `getrandom` crate ships QNX 8 support. | CERT MSC30-C, MSC32-C |
| S8 | Writes to the system are done to a temporary file, synced, then renamed into place, so a crash never leaves a half-written image. Check-then-use races on paths are avoided. | CERT FIO45-C |
| S9 | Least privilege: only the updater may write system files, and the updater may write nothing else. On QNX this is enforced by a security policy, not by convention. | CERT and AUTOSAR principle of minimal rights |
| S10 | C code (resource manager only): no unbounded string functions, every buffer length checked, every return value checked, no undefined behavior, no dynamic allocation in the request path. Checked by `clang-tidy` (cert-*, bugprone-* and analyzer checks) and `cppcheck` (`scripts/c-check.sh`), and on the target by Valgrind's Memcheck (`scripts/qnx-valgrind.sh`) and UndefinedBehaviorSanitizer (`scripts/qnx-sanitizers.sh`). | CERT C MEM, STR, ARR, EXP chapters; MISRA C principles |

## 4. Rust rules

Partly from the Rust API Guidelines (checklist IDs in brackets), partly our own for a security-critical updater.

| ID | Rule |
|---|---|
| R1 | `#![forbid(unsafe_code)]` in `uptane-core`. Unsafe code is allowed only in the FFI crate that talks to the C resource manager, each block with a comment stating why it is sound, and that crate is run under Miri on the host. |
| R2 | No panics on input. In library code `unwrap`, `expect`, `panic!`, unchecked indexing and unchecked arithmetic are denied by Clippy lints; tests may use them. |
| R3 | Identifiers that cross the public API get distinct types (today: ECU serial and hardware ID), so a caller cannot hand an ECU serial where a hardware ID belongs. Identifiers that never leave a module, such as key IDs inside signature checking, may stay plain strings. [C-NEWTYPE, C-CUSTOM-TYPE] |
| R4 | One error type for the core. Each variant says what failed and, where it applies, which attack it stopped (rollback, freeze, mix-and-match, arbitrary software, endless data). It implements `Error`, `Display` and `Debug`. [C-GOOD-ERR] |
| R5 | Fields are private; values are built through constructors that validate. Verified metadata can only be produced by the verification code, so unverified data cannot be passed off as verified. [C-STRUCT-PRIVATE, C-VALIDATE] |
| R6 | Every public type implements `Debug`, and common traits where they make sense. [C-DEBUG, C-COMMON-TRAITS] |
| R7 | Names follow Rust casing; conversions use `as_`, `to_`, `into_`. [C-CASE, C-CONV] |
| R8 | The crate root and every public function document what they do and when they return an error. [C-CRATE-DOC, C-FAILURE] |
| R9 | The core does no I/O and reads no clock and no random numbers. The caller passes in bytes and a trusted time. This keeps it deterministic, testable, and portable to QNX unchanged. |
| R10 | Short dependency chain. Each dependency is justified in `DECISIONS.md`. Minimum Rust version 1.85 (the QNX-shipped toolchain). `Cargo.lock` is committed and builds use `--locked`. No async runtime, `ring`, `aws-lc`, `tokio` or `reqwest` in the core. |
| R11 | All dependencies use permissive licenses, checked by `cargo deny`; known advisories checked by `cargo audit`. [C-PERMISSIVE] |

## 5. Uptane rules

From the Uptane Standard 2.1.0 and the Uptane Deployment Best Practices 2.1.0.

| ID | Rule |
|---|---|
| U1 | Full verification follows the standard's order (section 5.4.4.2). Each check names its section in a doc comment so a reader can hold code and standard side by side. |
| U2 | A signature threshold counts distinct keys, never signature entries, and a threshold of zero is invalid. |
| U3 | Time comes from the caller's secure time source, never from the update server or the metadata. |
| U4 | Root updates go one version at a time; each new Root must be signed by a threshold of the old Root's keys and of its own. |
| U5 | Director metadata has no delegations; each ECU serial appears at most once and must belong to this vehicle; hardware IDs must match; release counters never go down. |
| U6 | Director and Image repositories must agree on every image: same length, same hashes, same must-match custom fields. |
| U7 | Every download has a byte cap. Images are checked for length and every hash before anything is installed. |
| U8 | Key layout follows the deployment guide: Root keys offline with a high threshold; Director Timestamp, Snapshot and Targets keys online. Where the demo departs from this, `DECISIONS.md` says so. |

## 6. Checks run on every change

| Check | Command | Where |
|---|---|---|
| Format | `cargo fmt --all --check` | host |
| Lints | `cargo clippy --all-targets --locked -- -D warnings` | host |
| Tests | `cargo test --locked` on the newest stable and on 1.85.1 | host |
| Advisories | `cargo audit` | host |
| Licenses, bans, sources | `cargo deny check` | host |
| Fuzzing | `scripts/fuzz.sh`: cargo fuzz on full verification with one metadata file replaced by fuzz input, and on canonical JSON | host |
| Undefined behavior | Miri on the FFI crate (`keelson-ffi`) | host |
| C static checks | `scripts/c-check.sh`: clang-format, clang-tidy (cert-*, bugprone-*, analyzer) and cppcheck on the C, against the SDP headers | host |
| Memory errors | `scripts/qnx-valgrind.sh`: keelsond under Memcheck while it installs an update | QNX in QEMU |
| Undefined behavior in C | `scripts/qnx-sanitizers.sh`: keelsond built with UndefinedBehaviorSanitizer, same run | QNX in QEMU |
| Tests on target | `scripts/qnx-test.sh`: every workspace test binary run on QNX 8.0 | QNX in QEMU |
| Service launcher | `scripts/qnx-launcher-check.sh`: nothing of an old image survives its end or a switch | QNX in QEMU |
| Codelab | `scripts/codelab-check.sh`: every step of `docs/CODELAB.md`, on a VM of its own | QNX in QEMU |

## 7. Wording rules for anything a person reads

- Say "designed to align with" a standard, never "certified" or "compliant". Certification applies to a carmaker's processes, not to this project.
- No em dashes.
- Measure only our own software. Never publish timings or functional evaluations of QNX itself, and never compare QNX with another operating system (QNX licence terms, confirmed by QNX Developer Relations on the Devpost forum).

## Sources

| Source | Author | Version read | URL | License | How used |
|---|---|---|---|---|---|
| Engineering Practices: code review guide | Google | web, read 2026-12-10 | https://google.github.io/eng-practices/review/ | CC BY 3.0 | Section 2, distilled |
| SEI CERT C Coding Standard | Carnegie Mellon University, Software Engineering Institute | web edition, read 2026-12-10 | https://cmu-sei.github.io/secure-coding-standards/sei-cert-c-coding-standard/rules | Copyright CMU | Section 3, rule IDs cited only |
| SEI CERT C++ Coding Standard | Carnegie Mellon University, Software Engineering Institute | web edition | https://cmu-sei.github.io/secure-coding-standards/ | Copyright CMU | Section 3, principles only |
| Rust API Guidelines checklist | Rust library team | web, read 2026-12-10 | https://rust-lang.github.io/api-guidelines/checklist.html | MIT or Apache-2.0 | Section 4, checklist IDs cited |
| Uptane Standard for Design and Implementation | Uptane, IEEE-ISTO 6100 | 2.1.0 | https://uptane.org/docs/2.1.0/standard/uptane-standard | Community Specification License 1.0 | Section 5 and the verification code, section numbers cited |
| Uptane Deployment Best Practices | Uptane | 2.1.0 | https://uptane.org/docs/2.1.0/deployment/best-practices | Apache-2.0 (deployment-considerations repo) | Section 5, key layout and expiry guidance |
| MISRA C | MISRA | principles only | https://misra.org.uk/ | Paid standard, not reproduced | Section 3, principles only |
| AUTOSAR C++14 Guidelines | AUTOSAR | principles only | https://www.autosar.org/ | AUTOSAR terms, not reproduced | Section 3, principles only |
