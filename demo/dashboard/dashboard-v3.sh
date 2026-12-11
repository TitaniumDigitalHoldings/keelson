#!/bin/sh
# Keelson demo payload: dashboard version 3, a genuine and correctly signed
# release with a bug. It exits with an error on start, before it can report
# itself healthy, so the updater rolls the car back to version 2.
echo "dashboard v3: configuration error, exiting"
exit 1
