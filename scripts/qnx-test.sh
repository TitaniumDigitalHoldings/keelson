#!/bin/bash
# Build the workspace tests for QNX OS 8.0 x86_64 with QNX's Rust package (scripts/qnx-cargo.sh),
# run them on the QNX VM (scripts/vm.sh run), built without the security policy
# (VM_SECPOL=no VM_POLICY=none scripts/vm.sh image): the policy allows only what the demo does,
# and test binaries do more (DECISIONS D28). The full output, headed by the compiler, its package
# and the cargo that drove it, goes to results/qnx-tests-x86_64.log. Exits non-zero if any test
# fails.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
log=results/qnx-tests-x86_64.log
remote=/data/home/root/tests

mapfile -t binaries < <(scripts/qnx-cargo.sh test --no-run --workspace --message-format=json |
    grep -o '"executable":"[^"]*"' | cut -d'"' -f4 | sed 's/\\\\/\\/g')
[ ${#binaries[@]} -gt 0 ] || { echo "no test binaries were built" >&2; exit 1; }
# Cargo on Windows (a Windows-hosted SDP, DECISIONS D19) reports Windows paths.
for i in "${!binaries[@]}"; do
    case "${binaries[$i]}" in
    [A-Za-z]:*) binaries[$i]=$(wslpath -u "${binaries[$i]}") ;;
    esac
done

scripts/vm.sh ssh "rm -rf $remote && mkdir -p $remote"
scripts/vm.sh push "${binaries[@]}" "$remote/"

mkdir -p results
{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: scripts/qnx-test.sh"
    echo "target: $(scripts/vm.sh ssh uname -a)"
    scripts/qnx-cargo.sh --versions
    for binary in "${binaries[@]}"; do
        echo
        echo "== $(basename "$binary")"
        scripts/vm.sh ssh "$remote/$(basename "$binary")" 2>&1 || echo "exit status $?"
    done
} | tee "$log"

if grep -q -e '^test result: FAILED' -e '^exit status' "$log"; then
    exit 1
fi
passed=$(awk '/^test result: ok\./ { sum += $4 } END { print sum }' "$log")
echo "all $passed tests passed on QNX; log in $log"
