#!/bin/sh
# Keelson demo payload: the dashboard service, version 4, the fix for version 3.
# It tells the updater it started correctly, naming the slot the launcher
# started it from, then shows that it is running.
echo "healthy $KEELSON_SLOT" > /dev/ota
while :; do
    echo "dashboard v4 running"
    sleep 5
done
