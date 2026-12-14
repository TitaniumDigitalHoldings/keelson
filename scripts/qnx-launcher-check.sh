#!/bin/bash
# Check qnx/image/keelson-launch on the QNX VM (an image built without the security policy). It
# runs copies of the launcher pointed at /data/launcher-check, so the real service is untouched,
# with a probe image that starts a child ignoring SIGTERM. Two cases (DECISIONS D25):
#   1. The image exits by itself. Its child must be stopped before the next image starts.
#   2. The agent's SIGHUP arrives while the image, which also ignores SIGTERM, runs. The image
#      and its child must both end and a new image start.
# Logs to results/qnx-launcher-check.log; fails if a process survives.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
log=results/qnx-launcher-check.log
car() { scripts/vm.sh ssh "$@"; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
sed 's|/data/keelson/|/data/launcher-check/|g; s|/data/dashboard/launcher.pid|/data/launcher-check/launcher.pid|' \
    qnx/image/keelson-launch > "$work/launch"
cat > "$work/exits" <<'IMAGE'
#!/bin/sh
sh -c 'trap "" TERM; echo $$ >> /data/launcher-check/children; while :; do sleep 1; done' &
sleep 3
IMAGE
cat > "$work/stays" <<'IMAGE'
#!/bin/sh
trap "" TERM
echo $$ >> /data/launcher-check/images
sh -c 'trap "" TERM; echo $$ >> /data/launcher-check/children; while :; do sleep 1; done' &
sleep 60
IMAGE

car 'rm -rf /data/launcher-check; mkdir -p /data/launcher-check'
scripts/vm.sh push "$work/launch" "$work/exits" "$work/stays" /data/launcher-check/
{
    echo "date: $(date -u +%Y-%m-%dT%H:%M:%SZ)"
    echo "commit: $(git rev-parse --short HEAD)$(git diff --quiet HEAD -- . ':!results' || echo ' (uncommitted changes)')"
    echo "command: scripts/qnx-launcher-check.sh"
    echo "target: $(car uname -a)"
    echo
    car 'd=/data/launcher-check
         chmod 755 $d/exits $d/stays
         running() { kill -s 0 "$1" 2>/dev/null; }

         ln -sfn exits $d/current
         sh $d/launch </dev/null >$d/launch.out 2>&1 &
         launcher=$!
         sleep 20
         set -- $(cat $d/children)
         started=$#
         left=0
         while [ $# -gt 1 ]; do running "$1" && left=$((left + 1)); shift; done
         kill -s KILL $launcher
         echo "case 1, image exits by itself: started $started times; children of earlier images still running: $left"
         [ "$started" -ge 3 ] && [ "$left" -eq 0 ] && echo "case 1: PASS" || echo "case 1: FAIL"
         for c in $(cat $d/children); do kill -s KILL $c 2>/dev/null; done
         sleep 4
         rm -f $d/children

         ln -sfn stays $d/current
         sh $d/launch </dev/null >>$d/launch.out 2>&1 &
         launcher=$!
         sleep 3
         image=$(head -n 1 $d/images)
         child=$(head -n 1 $d/children)
         kill -s HUP $launcher
         sleep 5
         left=0
         running "$image" && left=$((left + 1))
         running "$child" && left=$((left + 1))
         restarted=$(wc -l < $d/images)
         kill -s KILL $launcher
         echo "case 2, SIGHUP to the launcher: first image and its child still running: $left; images started: $restarted"
         [ "$left" -eq 0 ] && [ "$restarted" -eq 2 ] && echo "case 2: PASS" || echo "case 2: FAIL"
         for p in $(cat $d/images $d/children); do kill -s KILL $p 2>/dev/null; done
         echo
         echo "== the launcher'"'"'s own output"
         cat $d/launch.out
         rm -rf $d'
} | tee "$log"
! grep -q FAIL "$log" && grep -q "case 2: PASS" "$log"
