#!/bin/bash
# Static checks for the C in this repository (RULEBOOK S10): clang-format (.clang-format), then
# clang-tidy with the CERT, bugprone and clang analyzer checks against the QNX SDP's own headers,
# then cppcheck. Warnings fail.
# Needs clang-tidy, cppcheck, and the SDP as QNX_SDP_WINDOWS (WSL) or QNX_TARGET and QNX_HOST.
set -euo pipefail
repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
if [ -n "${QNX_SDP_WINDOWS:-}" ]; then
    headers=$QNX_SDP_WINDOWS/target/qnx/usr/include
    compiler_headers=$QNX_SDP_WINDOWS/host/win64/x86_64/usr/lib/gcc/x86_64-pc-nto-qnx8.0.0/12.2.0/include
else
    : "${QNX_TARGET:?source qnxsdp-env.sh, or set QNX_SDP_WINDOWS on WSL}"
    headers=$QNX_TARGET/usr/include
    compiler_headers=$(ls -d "$QNX_HOST"/usr/lib/gcc/x86_64-pc-nto-qnx8.0.0/*/include | head -n 1)
fi
sources=(qnx/keelsond/keelsond.c docs/codelab/greeter.c)

clang-format --dry-run --Werror "${sources[@]}"

# The Annex K check is off: QNX's C library has no fprintf_s or memcpy_s, and the one memcpy
# is bounded just before it.
clang-tidy "${sources[@]}" --quiet --warnings-as-errors='*' \
    --checks='-*,cert-*,bugprone-*,clang-analyzer-*,-bugprone-easily-swappable-parameters,-clang-analyzer-security.insecureAPI.DeprecatedOrUnsafeBufferHandling' \
    -- -std=gnu11 -nostdinc -isystem "$compiler_headers" -isystem "$headers" \
    -I crates/keelson-ffi/include \
    -D__QNXNTO__ -D__QNX__=800 -D__X86_64__ -D__LITTLEENDIAN__ -D__ELF__ -U__linux__ -Ulinux -U__gnu_linux__
cppcheck --std=c11 --enable=warning,style,performance,portability --error-exitcode=1 --quiet \
    --suppress=missingIncludeSystem -I crates/keelson-ffi/include -D__QNXNTO__ "${sources[@]}"
echo "C checks passed"
