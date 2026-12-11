#!/bin/bash
# Linker for Rust's x86_64-pc-qnx target when building in WSL against a Windows-hosted QNX SDP.
# rustc passes absolute Linux paths; the SDP's qcc.exe needs Windows paths, so each argument that
# is an absolute path is translated with wslpath. With a Linux-hosted SDP this file is not used.
set -euo pipefail

: "${QNX_SDP_WINDOWS:?set QNX_SDP_WINDOWS to the SDP as seen from WSL, for example /mnt/c/Users/<you>/qnx800}"
QNX_HOST=$(wslpath -w "$QNX_SDP_WINDOWS/host/win64/x86_64")
QNX_TARGET=$(wslpath -w "$QNX_SDP_WINDOWS/target/qnx")
export QNX_HOST QNX_TARGET
export WSLENV="QNX_HOST:QNX_TARGET${WSLENV:+:$WSLENV}"

args=()
for arg in "$@"; do
    case "$arg" in
    /*) arg=$(wslpath -m "$arg") ;;
    esac
    args+=("$arg")
done
exec "$QNX_SDP_WINDOWS/host/win64/x86_64/usr/bin/qcc.exe" "${args[@]}"
