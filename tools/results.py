"""Check both QEMU runs per profile. Use --capture after rebuilding all images."""

import csv
import hashlib
import json
import shutil
import statistics
import sys
from pathlib import Path

inputs = Path("board/results")
out = Path("measurements")
out.mkdir(exist_ok=True)
modes = ["control", "station", "local"]


def write_csv(name, rows):
    with (out / name).open("w", newline="") as stream:
        writer = csv.DictWriter(stream, fieldnames=list(rows[0]), lineterminator="\n")
        writer.writeheader()
        writer.writerows(rows)


def capture():
    images = []
    for mode in modes:
        for chip in ("esp32c5", "esp32c3"):
            name = f"{chip}-{mode}"
            image = (inputs / f"{name}.bin").read_bytes()
            images.append(
                {
                    "build": name,
                    "bytes": len(image),
                    "sha256": hashlib.sha256(image).hexdigest(),
                }
            )
            shutil.copyfile(inputs / f"{name}.json", out / f"{name}.json")
        if mode != "control":
            for suffix in ("", "-shift"):
                name = f"esp32c3-{mode}{suffix}.log"
                shutil.copyfile(inputs / name, out / name)
    write_csv("images.csv", images)


def load_run(mode, suffix):
    lines = (out / f"esp32c3-{mode}{suffix}.log").read_text().splitlines()
    assert lines[-1] == "DONE" and "FAILED" not in lines
    assert any(line.startswith("BOARD esp32c3 stack=65536 ") for line in lines)
    workspace = int(
        next(line for line in lines if line.startswith("WORKSPACE ")).split()[1]
    )
    rows = [list(map(int, l.split()[1:])) for l in lines if l.startswith("BENCH ")]
    assert len(rows) == 99
    for i, (case, n, result, us, before, low, after, free) in enumerate(rows):
        assert (case, n) == divmod(i, 11) and result == 0 and us > 0
        assert before == after and 0 < low <= before and 0 < free < 65536
    return workspace, rows


if "--capture" in sys.argv:
    capture()
with (out / "images.csv").open() as f:
    sizes = {r["build"]: int(r["bytes"]) for r in csv.DictReader(f)}


def ram(mode):
    layout = json.loads((out / f"esp32c5-{mode}.json").read_text())["layout"]
    return next(s["used"] for s in layout if s["name"] == "HP SRAM")


table = []
for mode in modes[1:]:
    w, a = load_run(mode, "")
    w2, b = load_run(mode, "-shift")
    assert w == w2
    for case in range(9):
        x = [r for r in a if r[0] == case]
        y = [r for r in b if r[0] == case]
        ins = statistics.median(r[3] for r in x[1:]) * 1000
        control = statistics.median(r[3] for r in y[1:]) * 500
        delta = 100 * (control / ins - 1)
        assert abs(delta) < 0.1
        table.append(
            {
                "profile": mode,
                "blocks": [1, 3, 6][case // 3],
                "case": ["verify+decode", "allow", "deny"][case % 3],
                "c5_app": sizes[f"esp32c5-{mode}"],
                "c5_app_delta": sizes[f"esp32c5-{mode}"] - sizes["esp32c5-control"],
                "c5_static_hp": ram(mode),
                "c5_static_hp_delta": ram(mode) - ram("control"),
                "c3_workspace": w,
                "c3_stack_high": max(65536 - r[7] for r in x),
                "c3_extra_heap": max(r[4] - r[5] for r in x + y),
                "c3_guest_instructions": int(ins),
                "c3_shift_difference_pct": round(delta, 4),
                "c3_shift_stack_high": max(65536 - r[7] for r in y),
            }
        )
write_csv("station.csv", table)
print((out / "station.csv").read_text())
