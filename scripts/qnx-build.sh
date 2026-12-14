#!/bin/bash
# Build what runs on the QNX target: the update agent as a Rust static library, with QNX's Rust
# package (scripts/qnx-cargo.sh), and the resource manager keelsond linked against it, into
# target/qnx/x86_64-pc-nto-qnx800/release/keelsond.
set -euo pipefail

repo=$(cd "$(dirname "$0")/.." && pwd)
cd "$repo"
out=$repo/target/qnx/x86_64-pc-nto-qnx800/release

scripts/qnx-cargo.sh build --release -p keelson-ffi

if command -v qcc >/dev/null 2>&1; then
    qcc=qcc
else
    qcc=$repo/scripts/qcc-wsl.sh
fi
# The libraries after the archive are the ones QNX's rustc reports for the static library
# (scripts/qnx-cargo.sh rustc --release -p keelson-ffi --crate-type staticlib -- --print
# native-static-libs). QNX's crtn.o has no GNU-stack note, so the stack is marked
# non-executable explicitly, as rustc does for its own links.
"$qcc" -Vgcc_ntox86_64 -std=gnu11 -O2 -Wall -Wextra -Werror -fstack-protector-strong \
    -I "$repo/crates/keelson-ffi/include" \
    -o "$out/keelsond" "$repo/qnx/keelsond/keelsond.c" "$out/libkeelson_ffi.a" \
    -lgcc_s -lc -lm -lsocket -lregex -Wl,-z,noexecstack
echo "built ${out#"$repo"/}/keelsond"
