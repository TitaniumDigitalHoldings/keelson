#!/bin/sh
# Keelson demo payload: the dashboard service, version 2.
# It tells the updater it started correctly, naming the slot the launcher
# started it from, then shows that it is running. Like many daemons, it
# treats SIGHUP as "reload your settings" and keeps running, so replacing it
# needs the launcher's SIGTERM (DECISIONS D25).
trap 'echo "dashboard v2: reloading settings"' HUP
echo "healthy $KEELSON_SLOT" > /dev/ota
while :; do
    echo "dashboard v2 running"
    sleep 5
done
