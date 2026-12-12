#!/bin/bash
# Play one step of the demo: point the server at it, ask the car to check for updates, print
# what the car says on /dev/ota, and check every signed version manifest the check sent, as the
# Director would: signatures, VIN, and a report counter above the last one it accepted, which it
# keeps in target/demo/director-accepted (DECISIONS D30).   usage: demo/run-step.sh 03-attack-freeze
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
demo=$repo/target/demo
accepted=$demo/director-accepted
step=${1:?usage: demo/run-step.sh <step>}
[ -d "$demo/www/$step" ] || { echo "no step $step in $demo/www" >&2; exit 1; }
manifests() { ls "$demo/received" 2>/dev/null | wc -l; }
before=$(manifests)
ln -sfn "$step" "$demo/www/live"
echo "== $step"
echo "   $(cat "$demo/www/$step/ABOUT")"
"$repo/scripts/vm.sh" ssh 'echo check > /dev/ota && cat /dev/ota'
arrived=$(ls "$demo/received" 2>/dev/null | tail -n +"$((before + 1))")
[ -n "$arrived" ] || echo "-- no manifest arrived"
for file in $arrived; do
    after=()
    [ -s "$accepted" ] && after=(--after "$(cat "$accepted")")
    if result=$(cargo run --quiet --locked -p keelson-repo -- check-manifest \
        --keys "$demo/director-ecu-keys.json" --vin KEELSON-DEMO-0001 \
        --manifest "$demo/received/$file" "${after[@]}" 2>&1); then
        echo "-- the Director checks the car's manifest: $result"
        echo "$result" | sed -n 's/.* report \([0-9]*\) runs .*/\1/p' > "$accepted"
    else
        echo "-- the Director refuses a manifest: $result"
    fi
done
