#!/bin/bash
set -euo pipefail
export IDF_COMPONENT_MANAGER=0
chip=$1; shift
case "$chip" in
 esp32c3) arch=riscv32imc-unknown-none-elf;;
 esp32c5) arch=riscv32imac-unknown-none-elf;;
 *) exit 2;;
esac
dir=build-$chip
mkdir -p "$dir" results logs
for mode in "$@"; do
    echo "$chip $mode"
    RUSTC_BOOTSTRAP=1 cargo build --locked --release --lib -Zbuild-std=core \
        --target "$arch" --features "$mode"
    cp "target/$arch/release/libembedded_bench.a" "$dir/librustbench.a"
    if [ ! -f "$dir/build.ninja" ]; then
        idf.py -B "$dir" -D "SDKCONFIG=$PWD/$dir/sdkconfig" -D "IDF_TARGET=$chip" build
    else
        ninja -C "$dir"
    fi
    prefix=results/$chip-$mode
    cp "$dir/c5bench.bin" "$prefix.bin"
    python -m esp_idf_size --format json2 "$dir/c5bench.map" > "$prefix.json"
    if [ "$chip" = esp32c3 ] && [ "$mode" != control ]; then
        python emulate.py 0 > "$prefix.log"
        python emulate.py 1 > "$prefix-shift.log"
    fi
done
