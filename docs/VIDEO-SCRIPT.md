# Demo video script (draft, under 3 minutes)

For the owner to record. Everything shown runs live on QNX OS 8.0 in QEMU; nothing is mocked. No music, no third-party logos. Screen layout: left, a terminal on the car (`scripts/vm.sh ssh`) running `tail -f /data/dashboard/dashboard.log`, with `cat /dev/ota` shown after each step; right, the attacker's terminal on the host running `demo/run-step.sh`. Start from a freshly built car (`demo/build.sh`, `scripts/vm.sh run`, `demo/serve.sh`).

| Time | On screen | Narration |
|---|---|---|
| 0:00 to 0:20 | Title card, then the two terminals | A car's software comes from dozens of suppliers and arrives over the air. If an attacker steals an update server or one of its keys, they can push their own code into the car. Keelson is a QNX update agent that refuses anything the carmaker did not sign for this exact part of this exact car. |
| 0:20 to 0:35 | `cat /dev/ota` on the car | It runs on QNX OS 8.0 as a resource manager: any tool can read its status from `/dev/ota`. It checks every update with Uptane, the automotive industry's update-security standard. |
| 0:35 to 1:00 | Right: `demo/run-step.sh 01-update-v2`. Left: v1 stops, v2 starts | A genuine update. The car checks both of the carmaker's servers, installs version 2 into its spare slot, switches, and keeps it only after version 2 reports that it started correctly. |
| 1:00 to 1:45 | Steps 02, 03, 05, 06 and 07, one after another; each prints REFUSED with the attack's name | Now the attacks. Replaying old metadata to roll the car back: refused. Serving stale metadata to freeze it: refused. A four megabyte file to exhaust memory: refused after sixteen kilobytes. Stolen keys for one server: refused, because the second server never signed that image. Malware swapped in on a mirror: refused by its hash, and the running software never noticed. |
| 1:45 to 2:15 | Step 08. Left: v3 crashes every two seconds; after the trial, v2 is back | Fault injection. Version 3 is genuine and signed, but it crashes on start. The car runs it, it never reports healthy, and after twenty seconds the car switches back to version 2 on its own. No person touched it, and version 3 will never be installed again. |
| 2:15 to 2:30 | Left: `demo/policy-check.sh` output, "Operation not permitted" | The QNX security policy confines everything: the agent may attach only `/dev/ota` and keeps no root powers; even root on the car's shell may not stop the service. |
| 2:30 to 2:50 | The diagram from the README, then the Results table | Under the hood: Rust for every byte from the network, a small C resource manager, QNX pulses, process abilities, SLM and a generated security policy. 179 tests pass on QNX, an independent review's findings are fixed, and every claim links to a log. |
| 2:50 to 2:58 | Step 09, v4 running; end card | The fix arrives and installs. Keelson: the car runs only what its maker signed. |

Timings for the README's evidence table come from the final cut.
