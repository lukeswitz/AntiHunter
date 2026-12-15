# SPDX-FileCopyrightText: 2026 Luke Switzer
# SPDX-License-Identifier: PolyForm-Shield-1.0.0
import os

Import("env")

_scoped_dirs = tuple(
    os.path.join(os.path.realpath(env.subst(d)), "")
    for d in (
        "$PROJECT_DIR/Antihunter",
        "$PROJECT_LIBDEPS_DIR/$PIOENV/NimBLE-Arduino",
    )
)


def _ext_adv(env, node):
    if not os.path.realpath(node.srcnode().get_abspath()).startswith(_scoped_dirs):
        return node
    return env.Object(node, CPPDEFINES=list(env.get("CPPDEFINES", [])) + [("MYNEWT_VAL_BLE_EXT_ADV", 1)])


env.AddBuildMiddleware(_ext_adv)
