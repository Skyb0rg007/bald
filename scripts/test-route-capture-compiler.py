#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Focused checks for self-contained compiler-capture inputs."""

from __future__ import annotations

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
from pathlib import Path


SCRIPT = Path(__file__).with_name("route-capture-compiler.py")
SPEC = importlib.util.spec_from_file_location("route_capture_compiler", SCRIPT)
if SPEC is None or SPEC.loader is None:
    raise RuntimeError(f"cannot load {SCRIPT}")
MODULE = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(MODULE)


def main() -> None:
    compiler = shutil.which("cc")
    archiver = shutil.which("ar")
    if compiler is None or archiver is None:
        raise RuntimeError("route-capture-compiler test requires cc and ar")

    patterns = os.pathsep.join(("pueue-*", "pueued-*"))
    assert MODULE.should_preserve("/tmp/target/debug/deps/pueue-1234", patterns)
    assert MODULE.should_preserve("/tmp/target/debug/deps/pueued-5678", patterns)
    assert not MODULE.should_preserve(
        "/tmp/target/debug/deps/build_script_build-1234", patterns
    )
    assert MODULE.should_preserve(
        "/tmp/special/target/debug/deps/anything", "/tmp/special/*"
    )

    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        source = root / "value.c"
        source.write_text("int captured_value(void) { return 7; }\n", encoding="utf-8")
        member = root / "value.o"
        subprocess.run([compiler, "-c", str(source), "-o", str(member)], check=True)

        thin = root / "libvalue.a"
        subprocess.run(
            [archiver, "crsT", thin.name, member.name], cwd=root, check=True
        )
        rewritten, input_directory = MODULE.preserve_inputs(
            root / "capture", "thin", [str(thin)]
        )
        preserved = Path(rewritten[0])
        assert preserved.read_bytes()[:8] == b"!<arch>\n"

        # A preserved thin archive must not retain references to its source
        # tree.  Removing both originals still leaves a usable regular archive.
        thin.unlink()
        member.unlink()
        main_source = root / "main.c"
        main_source.write_text(
            "int captured_value(void);\n"
            "int main(void) { return captured_value() == 7 ? 0 : 1; }\n",
            encoding="utf-8",
        )
        executable = root / "check"
        subprocess.run(
            [compiler, str(main_source), str(preserved), "-o", str(executable)],
            check=True,
        )
        subprocess.run([str(executable)], check=True)
        assert preserved.parent == input_directory

        # Multicall compilers such as clang/clang++ select behavior from the
        # invoked path. The capture shim must not resolve that alias before
        # exec or record a replay path with different driver semantics.
        argv0_source = root / "argv0.c"
        argv0_source.write_text(
            "#include <string.h>\n"
            "int main(int argc, char **argv) {\n"
            "  return strstr(argv[0], \"++\") == 0;\n"
            "}\n",
            encoding="utf-8",
        )
        multicall = root / "multicall"
        subprocess.run(
            [compiler, str(argv0_source), "-o", str(multicall)], check=True
        )
        compiler_alias = root / "compiler++"
        compiler_alias.symlink_to(multicall)
        records = root / "records"
        environment = os.environ.copy()
        environment.update({
            "BALD_CAPTURE_COMPILER": str(compiler_alias),
            "BALD_CAPTURE_DIR": str(records),
        })
        subprocess.run([str(SCRIPT)], check=True, env=environment)
        record_paths = list(records.glob("compiler-*.json"))
        assert len(record_paths) == 1
        record = json.loads(record_paths[0].read_text(encoding="utf-8"))
        assert record["compiler"] == str(compiler_alias)

    print("route-capture-compiler: OK")


if __name__ == "__main__":
    main()
