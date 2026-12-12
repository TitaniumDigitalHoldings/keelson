#!/bin/bash
# Serve the demo repositories to the car: the step that target/demo/www/live points at, on the
# virbr0 address the car is configured with, and take the car's version manifests as the
# Director would (demo/server.py). Runs in the foreground.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
www=$repo/target/demo/www
received=$repo/target/demo/received
[ -e "$www/live" ] || ln -sfn 00-factory "$www/live"
# The reports, and the last report counter the Director accepted, start afresh with the server.
rm -rf "$received" "$repo/target/demo/director-accepted"
exec python3 "$repo/demo/server.py" "$www/live" "$received"
