#!/bin/bash
set -euo pipefail
cargo fmt --check
cargo clippy --locked --all-targets -- -D warnings
cargo test --locked
cargo test --locked --release
cargo clippy --locked --all-targets --features attenuation -- -D warnings
cargo test --locked --features attenuation
cargo test --locked --release --features attenuation
for curves in p256 p384 p256,p384; do
    cargo test --locked --features "$curves" --test conformance --test ecdsa
done
cargo clippy --locked --all-targets --all-features -- -D warnings
cargo test --locked --all-features
cargo test --locked --release --all-features
cargo run --locked --release --example station
RUSTDOCFLAGS="-D warnings" cargo doc --locked --no-deps
for target in thumbv8m.main-none-eabihf thumbv7em-none-eabihf wasm32-unknown-unknown riscv32imac-unknown-none-elf riscv32imc-unknown-none-elf; do
    RUSTC_BOOTSTRAP=1 cargo build --locked --release -Zbuild-std=core --target "$target"
    RUSTC_BOOTSTRAP=1 cargo build --locked --release --all-features -Zbuild-std=core --target "$target"
    RUSTC_BOOTSTRAP=1 cargo build --locked --release --features attenuation -Zbuild-std=core --target "$target"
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
