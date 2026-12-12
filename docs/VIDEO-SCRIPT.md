# Demo video script (under 3 minutes)

For the owner to record; [RECORDING-GUIDE.md](RECORDING-GUIDE.md) says how, step by step. Everything shown runs live on QNX OS 8.0 in QEMU; nothing is mocked. No music, no third-party logos.

Screen layout: on the left, the car: a shell on QNX (`scripts/vm.sh ssh`) following the service's output with `tail -f /data/dashboard/dashboard.log`. On the right, the carmaker's side: the host terminal where `demo/run-step.sh` points the server at each step, asks the car to check, prints what the car says on `/dev/ota`, and checks the signed report the car sends back. Start from a freshly built car.

| Time | On screen | Narration |
|---|---|---|
| 0:00 to 0:20 | Title card, then the two terminals | A car's software comes from dozens of suppliers and arrives over the air. If an attacker steals an update server or one of its keys, they can push their own code into the car. Keelson is a QNX update agent that refuses anything the carmaker did not sign for this exact part of this exact car. |
| 0:20 to 0:35 | Right: `scripts/vm.sh ssh uname -a`, then `demo/run-step.sh 00-factory` | This is QNX OS 8.0. Keelson runs as a resource manager, `/dev/ota`, under QNX's System Launch and Monitor, and checks every update with Uptane, the automotive industry's update-security standard. |
| 0:35 to 1:00 | Right: `demo/run-step.sh 01-update-v2`. Left: v1 stops, v2 starts | A genuine update. The car checks both of the carmaker's servers, installs version 2 into its spare slot, switches, and keeps it only after version 2 reports that it started correctly. |
| 1:00 to 1:45 | Steps 02 to 07, one after another; each prints REFUSED with the attack's name, then "the Director checks the car's manifest" | Now the attacks. Replaying old metadata to roll the car back: refused. Stale metadata to freeze it: refused. Files from two different moments: refused. A four megabyte file to exhaust memory: refused. Stolen keys for one server: refused, because the other server never signed that image. Malware swapped in on a mirror: refused by its hash. And each time, the car tells the carmaker: it signs a report naming the attack, and the server verifies the signature. |
| 1:45 to 2:15 | Step 08. Left: v3 crashes every two seconds; after the trial, v2 is back | Fault injection. Version 3 is genuine and signed, but it crashes on start. It never reports healthy, so after twenty seconds the car switches back to version 2 on its own, and never installs version 3 again. |
| 2:15 to 2:30 | Right: as root on the car, `kill -s TERM` the service's launcher: "Operation not permitted" | A QNX security policy confines everything: the agent may attach only `/dev/ota` and keeps no root powers, and even root on the car may not stop the service. |
| 2:30 to 2:50 | The diagram from the README, then its Results table | Under the hood: Rust for every byte from the network, a small C resource manager, QNX pulses, process abilities, SLM and a generated security policy. Two hundred and three tests pass on QNX, including repositories built by aktualizr's own tool, and every claim links to a log. |
| 2:50 to 2:58 | Right: `demo/run-step.sh 09-fixed-update`; left: v4 running; end card | The fix arrives and installs. Keelson: the car runs only what its maker signed. |

Timings for the README's evidence table come from the final cut.
