#!/bin/bash
# Play one step of the demo: point the server at it, ask the car to check for updates, print
# what the car says on /dev/ota, and check the signed version manifest the check sent to the
# Director (DECISIONS D30).   usage: demo/run-step.sh 03-attack-freeze
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
demo=$repo/target/demo
step=${1:?usage: demo/run-step.sh <step>}
[ -d "$demo/www/$step" ] || { echo "no step $step in $demo/www" >&2; exit 1; }
manifests() { ls "$demo/received" 2>/dev/null | wc -l; }
before=$(manifests)
ln -sfn "$step" "$demo/www/live"
echo "== $step"
echo "   $(cat "$demo/www/$step/ABOUT")"
"$repo/scripts/vm.sh" ssh 'echo check > /dev/ota && cat /dev/ota'
if [ "$(manifests)" -gt "$before" ]; then
    latest=$(ls "$demo/received"/manifest-*.json | tail -n 1)
    echo "-- the Director checks the car's manifest: $(cargo run --quiet --locked -p keelson-repo -- \
        check-manifest --keys "$demo/director-ecu-keys.json" --vin KEELSON-DEMO-0001 --manifest "$latest")"
else
    echo "-- no manifest arrived"
fi
