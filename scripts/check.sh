#!/bin/sh
# Every host check in RULEBOOK section 6. Stops at the first failure.
# Needs rustup with the 1.85.1 toolchain, cargo-deny and cargo-audit.
set -eu
cd "$(dirname "$0")/.."
cargo fmt --all --check
cargo clippy --all-targets --locked -- -D warnings
cargo +1.85.1 clippy --all-targets --locked -- -D warnings
cargo test --locked
cargo +1.85.1 test --locked
cargo deny --locked check
cargo audit
echo "all checks passed"
