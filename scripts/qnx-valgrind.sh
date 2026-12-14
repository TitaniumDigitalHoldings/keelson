#!/bin/bash
# Run keelsond under Valgrind's Memcheck on a fresh QNX VM (an image built without the security
# policy, VM_SECPOL=no, with demo/serve.sh running) while /dev/ota is used: status reads, a
# check that installs dashboard v2 (demo step 01), its health report and a few timer ticks. Under
# Valgrind the restart helper cannot change user, so the log shows a failed restart; the demo
# exercises that path without Valgrind.
# The report goes to results/qnx-valgrind-keelsond.log; any Memcheck error fails the script.
# The one suppression file, qnx/valgrind/keelsond.supp, covers a report from inside Rust's std
# and says why.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
car() { scripts/vm.sh ssh "$@"; }
log=results/qnx-valgrind-keelsond.log

ln -sfn 01-update-v2 target/demo/www/live
scripts/vm.sh push qnx/valgrind/keelsond.supp /data/
car 'slmctl "stop keelsond"; sleep 1; rm -f /data/valgrind-keelsond.log'
# The symbol options are the ones the image sets for login shells in VALGRIND_OPTS.
car 'valgrind --tool=memcheck --leak-check=full --error-exitcode=99 --log-file=/data/valgrind-keelsond.log \
        --extra-debuginfo-path=/data/valgrind --allow-mismatched-debuginfo=yes \
        --child-silent-after-fork=yes --suppressions=/data/keelsond.supp \
        /system/bin/keelsond -u 61 -g 61 -s 62:62 </dev/null >/dev/null 2>&1 &
     echo $! > /data/valgrind-keelsond.pid'
car 'for i in $(seq 1 60); do [ -e /dev/ota ] && break; sleep 1; done
     cat /dev/ota; echo check > /dev/ota; cat /dev/ota
     on -u 62:62 sh -c "echo healthy slot-b > /dev/ota"; sleep 5; cat /dev/ota
     kill -s TERM "$(cat /data/valgrind-keelsond.pid)"; sleep 5'
{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: scripts/qnx-valgrind.sh"
    echo "target: $(car uname -a)"
    echo
    car cat /data/valgrind-keelsond.log
} | tee "$log"
car 'slmctl "start keelsond"; slmctl "start dashboard"' || true
grep -q "ERROR SUMMARY: 0 errors" "$log"
