"""
ESP32-C5 esptool argument fix
"""
Import("env")  # noqa: F821

mcu = env.BoardConfig().get("build.mcu", "").lower()
if "esp32c5" not in mcu:
    Return()  # noqa: F821

import os
import sys

wrapper = os.path.join(env.subst("$PROJECT_DIR"), "scripts", "esptool_wrapper.py")
wrapper_cmd = '"{}" "{}"'.format(sys.executable, wrapper)
env["OBJCOPY"] = wrapper_cmd
env["ESPTOOLCMD"] = wrapper_cmd
env["UPLOADER"] = wrapper_cmd
