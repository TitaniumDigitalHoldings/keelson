#!/bin/bash
# Serve the demo repositories to the car: the step that target/demo/www/live points at,
# on the virbr0 address the car is configured with. Runs in the foreground.
set -euo pipefail
www=$(cd "$(dirname "$0")/.." && pwd)/target/demo/www
[ -e "$www/live" ] || ln -sfn 00-factory "$www/live"
exec python3 -m http.server 8080 --bind 192.168.122.1 --directory "$www/live"
