#!/bin/sh
# Keelson demo payload: the dashboard service, version 4, the fix for version 3.
# It tells the updater it started correctly, then shows that it is running.
echo healthy > /dev/ota
while :; do
    echo "dashboard v4 running"
    sleep 5
done
