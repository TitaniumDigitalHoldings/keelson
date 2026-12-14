#!/bin/bash
# On a car built with the security policy (scripts/vm.sh image with the default
# VM_SECPOL=secure), show what the policy stops: even root, logged in over ssh,
# may not signal the service's launcher. Without a policy root may signal any
# process. Output goes to results/qnx-policy-check.log.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
car() { scripts/vm.sh ssh "$@"; }

{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: demo/policy-check.sh"
    echo "target: $(car uname -a)"
    echo "image policy: $(sed -n "s/^OPT_SECPOL='\(.*\)'$/\1/p" qnx/vm/local/options)"
    echo
    echo "== root asks the launcher to stop (kill -s TERM, its pid from /data/dashboard/launcher.pid)"
    car 'id; kill -s TERM "$(cat /data/dashboard/launcher.pid)"; echo "exit status $?"' 2>&1 || true
    echo
    echo "== the service is still running"
    car 'slmctl active | grep -E "keelsond|dashboard"; tail -n 1 /data/dashboard/dashboard.log'
} 2>&1 | tee results/qnx-policy-check.log
