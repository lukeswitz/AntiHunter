#!/usr/bin/env python3
"""
Wrapper for the Tasmota-fork esptool bundled with the Seeed platform.
"""
import glob
import os
import subprocess
import sys

TRANSLATE = {
    "--flash-mode": "--flash_mode",
    "--flash-freq": "--flash_freq",
    "--flash-size": "--flash_size",
    "write-flash": "write_flash",
}

args = [TRANSLATE.get(a, a) for a in sys.argv[1:]]

if "write_flash" in args and "--no-stub" in args and "--no-compress" not in args and "-u" not in args:
    args = [a for a in args if a not in ("--compress", "-z")]
    idx = args.index("write_flash")
    args.insert(idx + 1, "--no-compress")

# Seeed platform pins the Tasmota fork
pio_home = os.environ.get("PLATFORMIO_HOME_DIR", os.path.expanduser("~/.platformio"))
candidates = sorted(glob.glob(os.path.join(pio_home, "packages", "tool-esptoolpy@src-*")))

if not candidates:
    sys.exit(
        "esptool_wrapper: cannot find tool-esptoolpy@src-* in {}."
        " Is the Seeed platform installed?".format(os.path.join(pio_home, "packages"))
    )

esptool = os.path.join(candidates[-1], "esptool.py")
sys.exit(subprocess.call([sys.executable, esptool] + args))
