# Devpost description (final text; the links are filled in when the repository and the video are public)

**Submission fields**
- **Category:** Automotive & Mobility.
- **Bonus:** every entry is considered for Best use of QNX-specific Technologies without opting in; the features, with their files, are under "Best use of QNX-specific technologies" below.
- **Best Codelab/Tutorial URL:** https://github.com/TitaniumDigitalHoldings/keelson/blob/main/docs/CODELAB.md, "Confine a QNX 8.0 service with procmgr_ability, SLM and a security policy you record". It is also there as `docs/CODELAB.pdf`.
- **Video:** the YouTube link, once it is uploaded.
- **Repository:** https://github.com/TitaniumDigitalHoldings/keelson
- **Project guide for judges:** `docs/PROJECT-GUIDE.pdf`, ten pages.

**Tagline (elevator pitch):** An update agent for cars on QNX, in Rust built by QNX's own toolchain, that checks every update against Uptane's Director and Image repositories and refuses six named attacks.

## Keelson in one paragraph

Keelson is an over-the-air update agent for QNX OS 8.0 that checks every update against both of Uptane's repositories, the Director and the Image repository, so stealing one update server's keys is not enough to put code into a car. In the video, live on QNX, it refuses six attacks and names each one: rollback, freeze, mix-and-match, endless data, and arbitrary software twice (from stolen Director keys, and from a file swapped on a mirror). Its verification and every byte from the network are Rust, compiled by QNX's own toolchain, the SDP 8.0 Rust package (rustc 1.85.1 for `x86_64-pc-nto-qnx800`), and 203 tests pass on the target. It runs as the QNX resource manager `/dev/ota`, under SLM and an enforced QNX security policy under which even root cannot stop the service.

## The video (2:53)

It opens (0:00 to 0:07) and closes (2:39 to 2:48) with AI-generated scenes. Everything between them runs live on QNX OS 8.0 in QEMU; the times are the final cut's, from the shot list in `docs/VIDEO-SCRIPT.md`:
- **0:09** an attack refused (the refusal is on screen at 0:14);
- **0:17** the QNX OS 8.0 version, target and toolchain on screen;
- **0:38** a genuine update installed and confirmed;
- **0:56 to 1:39** six attacks refused, each reported to the server in a signed report;
- **1:39** a live failure: a signed update crashes on QNX and the car rolls back on its own (`ROLLED BACK` at 2:07);
- **2:10** the QNX security policy refusing root (at 2:12);
- **2:18** the architecture, and at 2:27 the test results on QNX.

## Where QNX is on camera

- **0:09 to 2:18, and 2:32 to 2:39, the left half:** a shell on the car, QNX, following the service's output (`dashboard v1 running`, then v2, v3's crashes and v2 again).
- **0:17** `scripts/vm.sh ssh uname -a` prints `QNX qnxvm 8.0.0 2026/10/30-09:10:05EDT x86pc x86_64`; the test log's header below it names the same target and QNX's rustc 1.85.1 for `x86_64-pc-nto-qnx800`.
- **0:25** `file` on keelsond: an x86-64 ELF whose interpreter is QNX's `/usr/lib/ldqnx-64.so.2`.
- **0:35** `cat /dev/ota` on the car: the resource manager answers with the car's state.
- **2:07** `cat /dev/ota` again: `ROLLED BACK`.
- **2:12** root on the car tries to stop the service and gets `Operation not permitted` from the security policy.
- **2:27** `grep "^test result"` over the log of the tests run on QNX.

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

## Best use of QNX-specific technologies

Each QNX feature Keelson uses, the file that uses it, and the log from the QNX target that proves it (the same table, with more detail, is at the top of the README and in `docs/PROJECT-GUIDE.pdf`):
- **A resource manager over native message passing:** `/dev/ota` (`resmgr_attach`, `iofunc_*`, `dispatch_*`), reading each client's credentials from the message (`ConnectClientInfo_r`): `qnx/keelsond/keelsond.c`. Every demo step is a write to and a read of `/dev/ota`: `results/qnx-demo-timeline.log`.
- **A timer pulse to its own channel** drives trial deadlines and the rollback (`timer_create`, `SIGEV_PULSE_INIT`, `pulse_attach`): `qnx/keelsond/keelsond.c` (`start_ticks`); the rollback of v3 in `results/qnx-demo-timeline.log`.
- **Process manager abilities:** the agent gives up root right after attaching its path and keeps only the ability to become the service's account (`procmgr_ability`, `PROCMGR_AID_SETUID`/`SETGID` subranges, root domain denied and locked): `qnx/keelsond/keelsond.c` (`drop_root`).
- **SLM** starts and supervises the agent and the updatable service, with users and security types: `qnx/image/snippets/slm.keelson`, `qnx/image/keelson-launch`; the last line of `results/qnx-demo-timeline.log`.
- **A security policy** that `secpolgenerate` recorded while the whole demo ran, then enforced (`--secpol=secure`): the agent may attach only `/dev/ota`, the service has no privileged ability and no network, and even root cannot signal the service: `qnx/image/keelson.secpol`, `scripts/vm.sh`; `results/qnx-policy-check.log`, and the demo log's header reads `image policy: secure`.
- **Image customization with `mkqnximage`:** two service accounts, trust anchors read-only in `/system`, the agent's state and the A/B slots in `/data`: `qnx/image/snippets/`, `scripts/vm.sh`.
- **QNX's own Rust toolchain and `qcc`:** rustc 1.85.1 and its standard library for `x86_64-pc-nto-qnx800`, linked into rustup as QNX's documentation describes, and `qcc` for the C and the final link: `scripts/qnx-cargo.sh`, `scripts/qnx-build.sh`; 203 tests pass on the target, and the log's header names the compiler and its package: `results/qnx-tests-x86_64.log`.
- **Valgrind and UndefinedBehaviorSanitizer on the target:** `scripts/qnx-valgrind.sh`, `scripts/qnx-sanitizers.sh`; `results/qnx-valgrind-keelsond.log` (0 errors; 0 bytes definitely, indirectly or possibly lost), `results/qnx-sanitizers-keelsond.log` (no reports).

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
