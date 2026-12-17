#!/bin/bash
set -euo pipefail
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --release
cargo run --locked --release --example station
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
for target in riscv32imac-unknown-none-elf riscv32imc-unknown-none-elf; do
    RUSTC_BOOTSTRAP=1 cargo build --locked --release -Zbuild-std=core --target "$target"
done
(
    cd board
    cargo fmt --check
    for mode in control station local; do
        echo "Checking $mode"
        cargo clippy --locked --release --features "$mode" -- -D warnings
    done
)
python3 tools/results.py
