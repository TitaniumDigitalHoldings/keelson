#!/bin/bash
# Build everything the demo car needs, in order: keelsond for QNX, the demo
# repositories and the factory provisioning (keelson-repo demo, DECISIONS D21),
# and the QNX image that carries them. Then, each in its own terminal:
# scripts/vm.sh run, demo/serve.sh, and demo/run-all.sh (or demo/run-step.sh).
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
scripts/qnx-build.sh
cargo run --locked -p keelson-repo -- demo --out target/demo --images demo/dashboard \
    --server http://192.168.122.1:8080
ln -sfn 00-factory target/demo/www/live
scripts/vm.sh image
