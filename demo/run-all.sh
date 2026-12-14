#!/bin/bash
# Play every step of the demo in order on a freshly built car (scripts/vm.sh image, then run),
# with demo/serve.sh running. After each install it waits for the trial to end, then shows
# what runs. The whole session goes to results/qnx-demo-timeline.log.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
car() { scripts/vm.sh ssh "$@"; }

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: demo/run-all.sh"
    echo "target: $(car uname -a)"
    echo "image policy: $(sed -n "s/^OPT_SECPOL='\(.*\)'$/\1/p" qnx/vm/local/options)"
    for step in $(ls target/demo/www | grep -v '^live$'); do
        echo
        demo/run-step.sh "$step"
        for _ in $(seq 1 40); do
            car 'grep -q "^on trial" /dev/ota' || break
            sleep 1
        done
        echo "-- after the trial: $(car 'grep ^last /dev/ota')"
        echo "-- current -> $(car readlink /data/keelson/current); the service says: $(car tail -n 1 /data/dashboard/dashboard.log)"
    done
    echo
    echo "== A replay: the Director checks the car's first manifest again"
    first=$(ls target/demo/received | head -n 1)
    cargo run --quiet --locked -p keelson-repo -- check-manifest --keys target/demo/director-ecu-keys.json \
        --vin KEELSON-DEMO-0001 --manifest "target/demo/received/$first" \
        --after "$(cat target/demo/director-accepted)" 2>&1 || true
    echo
    echo "== What the service printed, in order (repeated lines counted)"
    car cat /data/dashboard/dashboard.log | uniq -c
    echo
    echo "== Times SLM started the service's launcher: $(car slog2info | grep -c "\[START\] Component 'dashboard'")"
} 2>&1 | tee results/qnx-demo-timeline.log
