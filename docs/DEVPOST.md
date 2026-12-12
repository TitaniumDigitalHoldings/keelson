# Devpost description (draft)

Category: Automotive & Mobility. Bonus: Best Use of QNX-specific Technologies.

## Inspiration

Cars now take software updates over the air for dozens of computers made by dozens of suppliers. Whoever controls the update path controls the car. The automotive industry wrote Uptane so that a car can refuse a malicious update even when an update server or a signing key has been stolen, and UN Regulations R155 and R156 now expect carmakers to protect their update process. We wanted that protection on QNX, where the car's critical software runs, in a memory-safe language, using what QNX gives a system integrator: resource managers, message passing, process abilities, SLM and security policies.

## What it does

Keelson is an update agent for QNX OS 8.0. It checks every update with Uptane 2.1.0 full verification against two repositories, the Director and the Image repository, so one compromised server is not enough. It installs an approved image into the free slot of an A/B pair, switches, and keeps it only if the new software reports itself healthy in time; otherwise it switches back on its own and never installs that image again. It runs as the resource manager `/dev/ota`, under SLM and an enforced security policy. Every refusal names the attack it stopped: rollback, freeze, mix-and-match, endless data or arbitrary software.

## How we built it

- `uptane-core` (Rust, no unsafe code, no I/O): the verification, step by step against the Uptane standard's section numbers, with 138 tests including one module per attack class.
- `updater` (Rust): HTTP with hard byte and time limits, crash-safe A/B slots, a trial with a monotonic deadline, and state that survives restarts without letting saved files bring in new keys.
- `keelsond` (C, about 300 lines): the QNX resource manager over a six-function C interface to the Rust agent. It reads each client's credentials from the message, uses a timer pulse to its own channel, and gives up root with `procmgr_ability` right after attaching its path.
- The QNX image, built with `mkqnximage`: two service accounts, trust anchors read-only in `/system`, SLM components, and a security policy recorded with `secpolgenerate` while the whole demo ran, then enforced.

## Evidence of QNX use

See the "Evidence of QNX use" table at the top of the README: each QNX technology with the files that use it and the log from the QNX target that proves it. 181 tests pass on QNX OS 8.0 x86_64 in QEMU; the full demo, six attacks and an automatic rollback, runs under the enforced policy; keelsond runs clean under Valgrind on the target.

## Challenges we ran into

- SLM accepts commands only from root, and allows two recoveries a minute; a non-root agent needed another way to restart the service, which led to a small launcher that SLM supervises.
- On a policy-development image, QNX's generator grants abilities on demand; that exposed our first restart method, a `kill -1`, as far too broad, and we replaced it with signalling one named process.
- An independent review found that a restart forgot rotated keys, that a power loss during a trial could let older software back in, and more. Each finding has a fix and a test.

## Accomplishments that we're proud of

Every claim in the README points to a test or to a log from the QNX target. The security policy that QNX's own tool generated matches the least-privilege design we wrote down before it existed: the agent may attach one path and may become one other account.

## What we learned

QNX's message-passing design makes privilege separation natural: the update logic, the service it updates and the shell each have their own account and type, and the kernel enforces the boundaries.

## What's next

Signed ECU version manifests, interop tests against aktualizr's `uptane-generator`, aarch64, switching whole boot images, and a production key layout with offline Root keys.

## Built with

QNX SDP 8.0 (8.0.6 update), QNX OS 8.0, Rust, C, QEMU, Uptane 2.1.0.

AI disclosure: built with an AI-native process.
