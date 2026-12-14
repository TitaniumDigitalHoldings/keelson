#!/bin/bash
# Build keelsond with UndefinedBehaviorSanitizer (RULEBOOK S10) and run it on the QNX VM while
# /dev/ota is used: status reads, a check that installs dashboard v2 (demo step 01) and its health
# report. Needs an image built without the security policy and with QNX's sanitizer libraries
# (VM_SECPOL=no VM_POLICY=none VM_SANITIZERS=yes scripts/vm.sh image) and demo/serve.sh running.
# The C is instrumented; the Rust library is checked by Miri and Valgrind instead. The run goes
# to results/qnx-sanitizers-keelsond.log; the script fails on any report, and unless keelsond
# installed and confirmed the update. AddressSanitizer is not used: on QNX its runtime faulted
# inside its own signal handler once keelsond had dropped root (see the phase 2 report).
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
out=$repo/target/qnx/x86_64-pc-nto-qnx800/release
log=results/qnx-sanitizers-keelsond.log
car() { scripts/vm.sh ssh "$@"; }

scripts/qnx-cargo.sh build --release -p keelson-ffi
if command -v qcc >/dev/null 2>&1; then
    qcc=qcc
else
    qcc=$repo/scripts/qcc-wsl.sh
fi
"$qcc" -Vgcc_ntox86_64 -std=gnu11 -O1 -g -fno-omit-frame-pointer \
    -fsanitize=undefined -fno-sanitize-recover=all -Wall -Wextra -Werror \
    -I "$repo/crates/keelson-ffi/include" \
    -o "$out/keelsond-sanitized" "$repo/qnx/keelsond/keelsond.c" "$out/libkeelson_ffi.a" \
    -lubsan -lgcc_s -lc -lm -lsocket -lregex -Wl,-z,noexecstack

ln -sfn 01-update-v2 target/demo/www/live
car 'mkdir -p /data/sanitizers'
scripts/vm.sh push "$out/keelsond-sanitized" /data/sanitizers/
car 'slmctl "stop keelsond"; sleep 1; rm -f /data/sanitizers/keelsond.log'
car 'UBSAN_OPTIONS=print_stacktrace=1 /data/sanitizers/keelsond-sanitized -u 61 -g 61 -s 62:62 \
        </dev/null >/data/sanitizers/keelsond.log 2>&1 &
     echo $! > /data/sanitizers/pid'
{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: scripts/qnx-sanitizers.sh"
    echo "target: $(car uname -a)"
    echo "build: qcc -fsanitize=undefined -fno-sanitize-recover=all"
    echo
    echo "== /dev/ota while keelsond-sanitized runs"
    car 'for i in $(seq 1 60); do [ -e /dev/ota ] && break; sleep 1; done
         cat /dev/ota; echo check > /dev/ota; cat /dev/ota
         on -u 62:62 sh -c "echo healthy slot-b > /dev/ota"; sleep 3; cat /dev/ota
         kill -s TERM "$(cat /data/sanitizers/pid)"; sleep 2' 2>&1 || true
    echo
    echo "== keelsond-sanitized's own output (a sanitizer report would appear here)"
    car cat /data/sanitizers/keelsond.log
} | tee "$log"
car 'slmctl "start keelsond"; slmctl "start dashboard"' || true
if grep -q -E "runtime error:|FATAL" "$log"; then
    exit 1
fi
grep -q "dashboard-v2.img reported healthy and is now installed" "$log"
