#!/bin/sh
# Keelson demo payload: the dashboard service, version 1 (factory install).
# It tells the updater it started correctly, then shows that it is running.
echo healthy > /dev/ota
while :; do
    echo "dashboard v1 running"
    sleep 5
done
