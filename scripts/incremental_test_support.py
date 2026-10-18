"""Process and assembly plumbing for incremental image regression tests."""

import os
import subprocess


def incremental_runner(test, directory, *, timeout=90, extra_env=None, capture_stdout=False):
    def run(arguments, fresh=False):
        environment = dict(os.environ, BALD_CACHE="0" if fresh else str(directory / "cache"),
                           RAYON_NUM_THREADS="1")
        environment.update(extra_env or {})
        result = subprocess.run(arguments, cwd=directory, env=environment,
                                capture_output=True, timeout=timeout)
        test.assertEqual(result.returncode, 0, result.stderr.decode(errors="replace"))
        stderr = result.stderr.decode(errors="replace")
        return (result.stdout.decode(errors="replace"), stderr) if capture_stdout else stderr
    return run


def assembly_writer(directory, run, target, *, object_suffix=".obj", source_prefix=""):
    def assemble(name, source):
        (directory / f"{name}.s").write_text(source_prefix + source)
        run(["clang", "-target", target, "-c", f"{name}.s", "-o", f"{name}{object_suffix}"])
    return assemble
