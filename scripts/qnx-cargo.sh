#!/bin/bash
# Run cargo for QNX OS 8.0 on x86_64: scripts/qnx-cargo.sh build --release -p <crate>
#
# Upstream Rust's x86_64-pc-qnx target is tier 3, so the standard library is built from source
# (-Zbuild-std) with a pinned nightly. The linker is the SDP's qcc: from PATH after sourcing
# qnxsdp-env.sh, or through scripts/qcc-wsl.sh when QNX_SDP_WINDOWS is set. DECISIONS D19.
set -euo pipefail

toolchain=nightly-2026-12-10
target=x86_64-pc-qnx
repo=$(cd "$(dirname "$0")/.." && pwd)

if ! command -v qcc >/dev/null 2>&1; then
    : "${QNX_SDP_WINDOWS:?qcc not found: source qnxsdp-env.sh, or set QNX_SDP_WINDOWS on WSL}"
    export CARGO_TARGET_X86_64_PC_QNX_LINKER=$repo/scripts/qcc-wsl.sh
    # qcc.exe hands every object file to ld on one Windows command line (32 KiB at most). A debug
    # build's 256 codegen units overflow it, so keep the object count down.
    export CARGO_INCREMENTAL=0 CARGO_PROFILE_DEV_CODEGEN_UNITS=16
fi

subcommand=$1
shift
exec cargo "+$toolchain" "$subcommand" -Zbuild-std --target "$target" --locked "$@"
