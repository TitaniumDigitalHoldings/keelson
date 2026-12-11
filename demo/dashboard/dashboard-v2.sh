#!/bin/sh
# Keelson demo payload: the dashboard service, version 2.
# It tells the updater it started correctly, then shows that it is running.
echo healthy > /dev/ota
while :; do
    echo "dashboard v2 running"
    sleep 5
done
