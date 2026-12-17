"""Run a C3 image, never touching USB. Capture the benchmark until DONE."""

import os
import shutil
import signal
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(os.environ["IDF_PATH"]) / "tools"))
from idf_py_actions.qemu_ext import QEMU_TARGETS

target = QEMU_TARGETS["esp32c3"]
exe = shutil.which(target.qemu_prog)
if not exe:
    exe = str(
        next(
            Path(".tools/tools/qemu-riscv32").glob("*/qemu/bin/qemu-system-riscv32")
        ).resolve()
    )
shift = int(sys.argv[1]) if len(sys.argv) > 1 else 0
assert shift in (0, 1)
os.chdir("build-esp32c3")
Path("count-efuse.bin").write_bytes(target.default_efuse)
subprocess.run(
    [
        sys.executable,
        "-m",
        "esptool",
        "--chip=esp32c3",
        "merge-bin",
        "--output=count.bin",
        "--pad-to-size=4MB",
        "@flash_args",
    ],
    check=True,
)
args = [
    exe,
    "-M",
    "esp32c3",
    "-nographic",
    "-serial",
    "mon:stdio",
    "-nic",
    "none",
    "-drive",
    "file=count.bin,if=mtd,format=raw",
    "-drive",
    "file=count-efuse.bin,if=none,format=raw,id=efuse",
    "-global",
    "driver=nvram.esp32c3.efuse,property=drive,value=efuse",
    "-global",
    "driver=timer.esp32c3.timg,property=wdt_disable,value=true",
    "-icount",
    f"shift={shift},sleep=off",
]


def timeout(*_):
    raise TimeoutError("C3 did not finish")


signal.signal(signal.SIGALRM, timeout)
signal.alarm(180)
with subprocess.Popen(
    args, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, errors="replace"
) as p:
    try:
        for line in p.stdout:
            print(line.rstrip(), flush=True)
            if line.strip() == "DONE":
                break
            if any(
                x in line
                for x in (
                    "FAILED",
                    "CPU halted",
                    "Guru Meditation",
                    "abort() was called",
                )
            ):
                raise SystemExit(1)
        else:
            raise SystemExit("QEMU stopped without results")
    finally:
        signal.alarm(0)
        p.terminate()
        try:
            p.wait(timeout=4)
        except subprocess.TimeoutExpired:
            p.kill()
