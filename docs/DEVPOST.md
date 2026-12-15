# Devpost description (final text; the links are filled in when the repository and the video are public)

**Submission fields**
- **Category:** Automotive & Mobility.
- **Bonus:** every entry is considered for Best use of QNX-specific Technologies without opting in.
- **Best Codelab/Tutorial URL:** the public repository's `docs/CODELAB.md`, "Confine a QNX 8.0 service with procmgr_ability, SLM and a security policy you record". It is also there as `docs/CODELAB.pdf`.
- **Video:** the YouTube link, once it is uploaded.
- **Repository:** the public repository's URL.
- **Project guide for judges:** `docs/PROJECT-GUIDE.pdf`, ten pages.

## The video (2:54)

Everything in it runs live on QNX OS 8.0 in QEMU; the timestamps are fixed by the shot list in `docs/VIDEO-SCRIPT.md`:
- **0:04** an attack refused;
- **0:12** the QNX OS 8.0 version, target and toolchain on screen;
- **0:33** a genuine update installed and confirmed;
- **0:55 to 1:40** six attacks refused, each reported to the server in a signed report;
- **1:40** a live failure: a signed update crashes on QNX and the car rolls back on its own;
- **2:11** the QNX security policy refusing root;
- **2:22** the architecture and the test results on QNX.

## Inspiration

Cars now take software updates over the air for dozens of computers made by dozens of suppliers, so whoever controls the update path controls the car. The automotive industry wrote Uptane for this: with it, a car can refuse a malicious update even when an update server or a signing key has been stolen. UN Regulations R155 and R156 now expect carmakers to protect their update process. We wanted that protection on QNX, where the car's critical software runs, in a memory-safe language. And we wanted to use what QNX gives a system integrator: resource managers, message passing, process abilities, SLM and security policies.

## What it does

Keelson is an update agent for QNX OS 8.0.
- **Verification.** It checks every update with Uptane 2.1.0 full verification against two repositories, the Director and the Image repository, so one compromised server is not enough. Every refusal names the attack it stopped: rollback, freeze, mix-and-match, endless data or arbitrary software.
- **Install and rollback.** It installs an approved image into the free slot of an A/B pair, switches, and keeps it only if the new software reports itself healthy in time. Otherwise it switches back on its own and never installs that image again.
- **Reporting.** After every check it sends the carmaker a signed version manifest: the image it runs and the attack it refused, if any.
- **On QNX.** It runs as the resource manager `/dev/ota`, under SLM and an enforced security policy.

## How we built it

- **`uptane-core`** (Rust, no unsafe code, no I/O): the verification, following the Uptane standard's section numbers. It has 148 tests, with one module per attack class, and nine that verify repositories written by `uptane-generator`, the repository tool of aktualizr, the Uptane project's own client.
- **`updater`** (Rust):
  - HTTP with hard byte and time limits;
  - crash-safe A/B slots and a trial with a monotonic deadline;
  - state that survives restarts without letting saved files bring in new keys;
  - ECU and vehicle version manifests signed with the ECU's own Ed25519 key, in aktualizr's format.
- **`keelsond`** (C, about 300 lines): the QNX resource manager over a six-function C interface to the Rust agent. It reads each client's credentials from the message, uses a timer pulse to its own channel, and gives up root with `procmgr_ability` right after attaching its path.
- **The toolchain:** QNX SDP 8.0's own Rust package, rustc 1.85.1 with its standard library for `x86_64-pc-nto-qnx800`, linked into rustup as QNX's documentation describes, and the SDP's `qcc` for the C and the final link.
- **The QNX image**, built with `mkqnximage`: two service accounts, trust anchors read-only in `/system`, SLM components, and a security policy that `secpolgenerate` recorded while the whole demo ran, then enforced.

## Evidence of QNX use

See the "Evidence of QNX use" table at the top of the README, and the project guide (`docs/PROJECT-GUIDE.pdf`): each QNX technology, the files that use it, and the log from the QNX target that proves it.
- 203 tests pass on QNX OS 8.0 x86_64 in QEMU.
- The full demo runs under the enforced policy: six attacks refused, an automatic rollback, and a verified signed report after every step.
- keelsond runs clean under Valgrind and UndefinedBehaviorSanitizer on the target.

## Challenges we ran into

- **Restarting the service without root.** SLM accepts commands only from root and allows two recoveries a minute. A non-root agent needed another way to restart the service, which led to a small launcher that SLM supervises.
- **Generating the policy.** On a policy-development image, QNX's generator grants abilities on demand. That exposed our first restart method, a `kill -1`, as far too broad; we replaced it with signalling one named process.
- **Interop.** The tests against aktualizr's tool showed it keeps old assignments unless they are cleared, which yields two images for one ECU. Uptane forbids that, and both aktualizr's client and ours refuse it.
- **Independent review.** A separate reviewer that did not write the code found, in four rounds, that a restart forgot rotated keys, that a power loss during a trial could let older software back in, and more. Each finding has a fix and a test, except one limit we document.

## Accomplishments that we're proud of

Every claim in the README points to a test or to a log from the QNX target. The security policy that QNX's own tool generated matches the least-privilege design we wrote down before it existed: the agent may attach one path and may become one other account.

## What we learned

QNX's message-passing design makes privilege separation natural. The update logic, the service it updates and the shell each have their own account and type, and the kernel enforces the boundaries. We wrote the method up as a codelab that confines a small service the same way, every step tested on QNX.

## What's next

- Reports from secondary ECUs.
- ECU keys in hardware.
- A supervisor separate from the service's account.
- aarch64 hardware.
- A production key layout with offline Root keys.

## Built with

QNX SDP 8.0 (8.0.6 update) and its Rust toolchain (rustc 1.85.1), QNX OS 8.0, Rust, C, QEMU, Uptane 2.1.0, aktualizr's uptane-generator (for tests).

Built with an AI-native process in which every change is reviewed and tested against real use.

The opening and closing scenes and the narration were generated with AI; everything between them is the project running live on QNX.
