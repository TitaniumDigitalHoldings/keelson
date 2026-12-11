#!/bin/bash
# Play one step of the demo: point the server at it, ask the car to check for updates,
# and print what the car says on /dev/ota.   usage: demo/run-step.sh 03-attack-freeze
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
www=$repo/target/demo/www
step=${1:?usage: demo/run-step.sh <step>}
[ -d "$www/$step" ] || { echo "no step $step in $www" >&2; exit 1; }
ln -sfn "$step" "$www/live"
echo "== $step"
echo "   $(cat "$www/$step/ABOUT")"
"$repo/scripts/vm.sh" ssh 'echo check > /dev/ota && cat /dev/ota'
