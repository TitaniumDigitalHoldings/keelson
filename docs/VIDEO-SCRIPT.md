# Demo video: timed shot list (final, 2:53)

Between the opening and the closing, everything shown runs live on QNX OS 8.0, x86_64, in QEMU with KVM; nothing is mocked, and the live failure and recovery stay in. The opening (0:00 to 0:07) and the closing (2:39 to 2:48) are AI-generated scenes, not footage of the project. No music, no logos, no third-party marks; the only text cards are plain type. Every time below is the final cut's, measured from its captions and frames. The final cut drops four silent stretches of still screen from the recorded master (4 s in S03 before `cat /dev/ota`, and the held last frames of S04f, S06 and S07: 2 s, 3 s and 6 s) and shortens the title card from 4 s to 2 s; nothing that moves or is spoken was cut.

**Screen.** One terminal window, split in two. Left: the car, a shell on QNX following the service's output (`scripts/vm.sh ssh tail -f /data/dashboard/dashboard.log`). Right: the host, where `demo/run-step.sh` points the server at a step, asks the car to check, prints what the car says on `/dev/ota`, and checks the signed report the car sends back. For shot S07 the right pane is zoomed to the full window.

**Evidence of QNX use on screen.** S02 shows the QNX version and target (`uname -a` on the car); the compiler that built the tests, QNX's own rustc 1.85.1 for `x86_64-pc-nto-qnx800`, and the SDP package it came from (the header of `results/qnx-tests-x86_64.log`); and the agent built for QNX (`file` on the binary: an x86-64 ELF whose interpreter is QNX's `ldqnx-64.so.2`).

| Time | Shot | On screen (exact action) | Narration |
|---|---|---|---|
| 0:00 to 0:07 | Opening | AI-generated scene, not the project: a security camera's night view of a car park in the rain, someone at a car's open door | Even when you feel secure, the unthinkable can happen when you least expect it. |
| 0:07 to 0:09 | C1 | Title card: "Keelson", "Secure over-the-air updates for cars", "Built on QNX OS 8.0" | (none) |
| 0:09 to 0:17 | S01 | Cold open, cut from S04e: `demo/run-step.sh 06-attack-compromised-director`, then `REFUSED (arbitrary software attack)` | Steal one update server's keys, and you could push your own code into a car. |
| 0:17 to 0:38 | S02 | Right: `scripts/vm.sh ssh uname -a`; `head -n 7 results/qnx-tests-x86_64.log`; `file target/qnx/x86_64-pc-nto-qnx800/release/keelsond`; `scripts/vm.sh ssh cat /dev/ota` | Keelson refuses any update the carmaker did not sign for this exact part of this exact car. / This is QNX OS 8.0 in QEMU. Keelson runs as a resource manager, /dev/ota, built with QNX's own compiler. |
| 0:38 to 0:56 | S03 | Right: `demo/run-step.sh 00-factory`, `demo/run-step.sh 01-update-v2`, then `scripts/vm.sh ssh cat /dev/ota` ("reported healthy and is now installed"). Left: `dashboard v1 running`, then `dashboard v2 running` | A genuine update first. The car checks both of the carmaker's servers, installs version two in its spare slot, switches, and keeps it only after version two reports it started correctly. |
| 0:56 to 1:02 | S04a | `demo/run-step.sh 02-attack-rollback`: `REFUSED (rollback attack)` | Now the attacks. Old metadata replayed to roll the car back: refused. Stale metadata to freeze it: refused. |
| 1:02 to 1:08 | S04b | `demo/run-step.sh 03-attack-freeze`: `REFUSED (freeze attack)` | (continues) |
| 1:08 to 1:14 | S04c | `demo/run-step.sh 04-attack-mix-and-match`: `REFUSED (mix-and-match attack)` | Files from two different moments: refused. A four megabyte file to exhaust memory: refused. Stolen keys for one server: refused. |
| 1:14 to 1:20 | S04d | `demo/run-step.sh 05-attack-endless-data`: `REFUSED (endless data attack)` | (continues) |
| 1:20 to 1:26 | S04e | `demo/run-step.sh 06-attack-compromised-director`: `REFUSED (arbitrary software attack)` | (continues) |
| 1:26 to 1:39 | S04f | `demo/run-step.sh 07-attack-tampered-image`: `REFUSED ... does not match its sha256 hash`, then the line "the Director checks the car's manifest: signature verified ... attacks detected: ..." | Malware swapped in on a mirror: refused by its hash. / Each time, the car signs a report naming the attack, and the server checks it. |
| 1:39 to 2:10 | S05 | Live failure and recovery. Right: `demo/run-step.sh 08-broken-update` ("on trial: dashboard-v3.img"). Left: `dashboard v3: configuration error, exiting` every 2 seconds, then `dashboard v2 running` again. Right: `scripts/vm.sh ssh cat /dev/ota`: `ROLLED BACK` | Now a live failure. Version three is genuine and signed, but it crashes on start. / It never reports healthy, so after twenty seconds the car switches back to version two on its own, and never installs version three again. |
| 2:10 to 2:18 | S06 | Right: `scripts/vm.sh ssh 'kill -s TERM $(cat /data/dashboard/launcher.pid)'`: `Operation not permitted`. Left keeps printing `dashboard v2 running` | A QNX security policy confines it all. Even root on the car may not stop the service. |
| 2:18 to 2:32 | S07 | Right pane zoomed: `sed -n '/^## How it is built/,/^| Crate/p' README.md` (the diagram), then `grep -h "^test result" results/qnx-tests-x86_64.log`, then `ls results` | Under the hood: Rust for every byte from the network, QNX message passing, process abilities and SLM. Two hundred and three tests pass on QNX, and every claim links to a log. |
| 2:32 to 2:39 | S08 | `demo/run-step.sh 09-fixed-update`. Left: `dashboard v4 running` | The fix arrives, and installs. |
| 2:39 to 2:48 | Closing | AI-generated scene, not the project: the same car park by day, the thief at the car's open door, a cut-in of the car's screen reading "Update refused. Not signed by the carmaker.", then police arriving | When your security and peace of mind matter most, Keelson is there to protect one of your biggest investments. |
| 2:48 to 2:53 | C2 | Title card: "Keelson", "The car runs only what its maker signed.", "Built on QNX OS 8.0" | Keelson. The car runs only what its maker signed. |

**What each claim rests on.**
- The six refusals, the rollback and the signed reports: `results/qnx-demo-timeline.log`.
- Root refused: `results/qnx-policy-check.log`.
- 203 tests: `results/qnx-tests-x86_64.log`.
- Resource manager, message passing, process abilities and SLM: the README's evidence table.

**Captions** carry every spoken word, burned in, with `/dev/ota` written as it looks. The same captions go to YouTube as an SRT.

**Video moments for the README's evidence table and Devpost** (final cut):
- 0:09 an attack refused (the refusal on screen at 0:14);
- 0:17 QNX OS 8.0 version, target and toolchain (`uname -a` at 0:17, `file` at 0:25, `cat /dev/ota` at 0:35);
- 0:38 an update installed and confirmed;
- 0:56 to 1:39 six attacks refused;
- 1:39 live failure and automatic rollback (`ROLLED BACK` at 2:07);
- 2:10 the security policy refusing root (`Operation not permitted` at 2:12);
- 2:18 the architecture, and at 2:27 the test results on QNX.
