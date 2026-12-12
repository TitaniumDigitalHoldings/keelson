#!/bin/sh
# Keelson demo payload: the dashboard service, version 2.
# It tells the updater it started correctly, naming the slot the launcher
# started it from, then shows that it is running. It handles SIGTERM and
# keeps going, as a careless service might, so replacing it needs the
# launcher's SIGKILL (DECISIONS D25).
trap 'echo "dashboard v2: asked to stop, carrying on"' TERM
echo "healthy $KEELSON_SLOT" > /dev/ota
while :; do
    echo "dashboard v2 running"
    sleep 5
done
