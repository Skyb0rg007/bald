"""Emscripten tool overlays for dynamic-linking runtime tests."""

import os
from pathlib import Path


def prepare_tools(directory, sdk, linker, *, partial=False):
    environment = dict(os.environ, EMCC_CORES="2", RAYON_NUM_THREADS="2",
                       EMCC_SKIP_SANITY_CHECK="1")
    if partial:
        environment["BALD_REAL_LINKER"] = str(linker)
        linker = Path(__file__).with_name("wasm-partial-driver.py").resolve()
    tools = directory / "llvm"
    tools.mkdir()
    for tool in (sdk / "upstream/bin").iterdir():
        (tools / tool.name).symlink_to(linker if tool.name == "wasm-ld" else tool)
    return tools, environment
