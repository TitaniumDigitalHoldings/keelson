#!/bin/bash
# Run cargo for QNX OS 8.0 on x86_64 with QNX's own Rust package (DECISIONS D19):
#   scripts/qnx-cargo.sh build --release -p <crate>
#   scripts/qnx-cargo.sh --versions     the compiler, its package and the cargo, for log headers
#
# QNX SDP 8.0's Rust package ships rustc 1.85.1 and a prebuilt standard library for
# x86_64-pc-nto-qnx800, but no cargo. As QNX's documentation for rustc says, it is linked into
# rustup as a custom toolchain, once, on the host the SDP is installed for:
#   rustup toolchain link qnx800 <SDP>/host/<os>/x86_64/usr
# rustup then runs it with the cargo of an installed release channel. The target names the SDP's
# qcc as its linker. Output goes to target/qnx, apart from the host's own builds in target/.
#
# With a Linux-hosted SDP, source qnxsdp-env.sh first. In WSL with a Windows-hosted SDP, set
# QNX_SDP_WINDOWS (for example /mnt/c/Users/<you>/qnx800): QNX's rustc is then a Windows program,
# so cargo runs on Windows through cmd.exe after the SDP's qnxsdp-env.bat, the way scripts/vm.sh
# runs mkqnximage. That command line passes through cmd.exe unquoted, so the SDP's path and the
# arguments must not contain spaces or cmd.exe's special characters.
set -euo pipefail

toolchain=qnx800
target=x86_64-pc-nto-qnx800
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"

if command -v qcc >/dev/null 2>&1; then
    sdp=$(cd "$QNX_HOST/../../.." && pwd)
    run() { "$@"; }
else
    : "${QNX_SDP_WINDOWS:?qcc not found: source qnxsdp-env.sh, or set QNX_SDP_WINDOWS on WSL}"
    sdp=$QNX_SDP_WINDOWS
    env_bat=$(wslpath -w "$QNX_SDP_WINDOWS/qnxsdp-env.bat")
    # qcc.exe hands every object file to ld on one Windows command line (32 KiB at most). A debug
    # build's 256 codegen units overflow it, so keep the object count down.
    export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_CODEGEN_UNITS=16
    export WSLENV="CARGO_INCREMENTAL:CARGO_PROFILE_DEV_CODEGEN_UNITS${WSLENV:+:$WSLENV}"
    # rustup's default home on Windows goes on PATH first; qnxsdp-env.bat then puts the SDP's tools
    # before it. %PATH% is expanded when cmd.exe reads the line, so the set comes before the call.
    run() {
        cmd.exe /c "set PATH=%USERPROFILE%\\.cargo\\bin;%PATH%&& call $env_bat >nul && $*" | tr -d '\r'
    }
fi

if [ "${1:-}" = --versions ]; then
    packages=$(cd "$sdp/.packages/metadata" && ls -d com.qnx.qnx800.host.*.rust/*/ |
        sed 's|/$||; s|/| |' | paste -sd ';')
    echo "rustc: $(run rustup run "$toolchain" rustc --version), target $target"
    echo "rust package: $packages"
    echo "cargo: $(run cargo "+$toolchain" --version 2>/dev/null)"
    exit 0
fi

subcommand=$1
shift
run cargo "+$toolchain" "$subcommand" --target "$target" --locked --target-dir target/qnx "$@"
