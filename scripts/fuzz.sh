#!/bin/bash
# Fuzz the metadata parsers and the canonical JSON encoder (RULEBOOK section 6) with cargo fuzz:
#   scripts/fuzz.sh [seconds per target, default 900]
# The metadata target starts from genuine files of the demo repositories (demo/build.sh writes
# them). A summary per target goes to results/fuzz.log; a crash fails the script and leaves its
# input in fuzz/artifacts/<target>/.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
seconds=${1:-900}
toolchain=nightly-2026-12-10
log=$repo/results/fuzz.log
cd "$repo/fuzz"

# Seed inputs: a selector byte (even for the Director, odd for the Image repository; the file is
# picked by the byte divided by two, as in fuzz_targets/metadata.rs) and then a genuine file.
mkdir -p corpus/metadata corpus/canonical_json
step=$repo/target/demo/www/01-update-v2
seed() { { printf "\\$(printf '%03o' "$1")"; cat "$2"; } > "corpus/metadata/seed-$1"; }
for parity in 0 1; do
    dir=$step/director
    [ "$parity" = 1 ] && dir=$step/image
    seed $((0 + parity)) "$dir/1.root.json"
    seed $((2 + parity)) "$dir/1.root.json"
    seed $((4 + parity)) "$dir/timestamp.json"
    seed $((6 + parity)) "$dir/snapshot.json"
    seed $((8 + parity)) "$dir/targets.json"
done
cp "$step"/director/*.json corpus/canonical_json/

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git -C "$repo" rev-parse --short HEAD)$(git -C "$repo" diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: scripts/fuzz.sh${1:+ $1}"
    echo "rustc: $(rustc "+$toolchain" --version)"
    echo "seconds per target: $seconds"
} > "$log"
failed=0
for target in metadata canonical_json; do
    out=$(mktemp)
    if cargo "+$toolchain" fuzz run "$target" -- -max_total_time="$seconds" > "$out" 2>&1; then
        {
            echo
            echo "== $target: no crash"
            grep -a -E '^#[0-9]+[[:space:]]+DONE|^Done [0-9]+ runs' "$out"
        } >> "$log"
    else
        failed=1
        {
            echo
            echo "== $target: FAILED, the input is in fuzz/artifacts/$target/"
            grep -a -E 'panicked|^SUMMARY|^Error' "$out"
        } >> "$log"
    fi
    rm -f "$out"
done
cat "$log"
exit "$failed"
