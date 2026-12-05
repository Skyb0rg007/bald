#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Checks for bench-build.py's input discovery and argument rewriting."""

import importlib.util
import subprocess
import sys
import tempfile
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
spec = importlib.util.spec_from_file_location("bench_build", Path(__file__).with_name("bench-build.py"))
bench_build = importlib.util.module_from_spec(spec)
spec.loader.exec_module(bench_build)


def main() -> None:
    with tempfile.TemporaryDirectory() as directory:
        cwd = Path(directory)
        (cwd / "build/obj").mkdir(parents=True)
        (cwd / "build/lib").mkdir()
        for name in ("main.o", "member.o"):
            (cwd / "build/obj" / name).write_bytes(b"\x7fELF")
        (cwd / "app.map").write_text("{ global: *; };\n")
        # A thin archive names its member beside it.
        subprocess.run(["ar", "rcT", "build/lib/libthin.a", "build/obj/member.o"], cwd=cwd, check=True)
        argv = ["-pie", "-dynamic-linker", "/bin/sh", "-o", "build/unit-test/test_x.tmp",
                "build/obj/main.o", "--start-lib", "build/lib/libthin.a", "--end-lib",
                "--version-script=app.map", "-Lbuild/lib", "-lm", "/bin/sh"]
        relative, absolute = bench_build.link_inputs(argv, cwd)
        assert relative == ["build/obj/main.o", "build/lib/libthin.a", "build/obj/member.o", "app.map"], relative
        # The dynamic linker is a path, not an input; the trailing /bin/sh is.
        assert absolute == ["/bin/sh"], absolute
        assert bench_build.build_relative(argv) == "unit-test/test_x"

        corpus = cwd / "corpus"
        corpus.mkdir()
        (corpus / "links.json").write_text(
            '{"links": [{"argv": %s, "output": "unit-test/test_x"}], "system_inputs": {}}'
            % str(argv).replace("'", '"'))
        loaded = bench_build.Corpus(corpus)
        rewritten = loaded.argv(loaded.links[0], Path("/out/test_x.tmp"),
                                {"build/obj/main.o": "/edit/main.o"})
        assert rewritten[rewritten.index("-o") + 1] == "/out/test_x.tmp"
        assert "/edit/main.o" in rewritten and "build/obj/main.o" not in rewritten
        assert loaded.changed_system_inputs() == []
    print("bench-build: OK")


if __name__ == "__main__":
    main()
