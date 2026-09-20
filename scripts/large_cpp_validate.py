"""Untimed application smoke checks for the large-C++ corpus."""

import re
import subprocess

from bench_env import controlled_environment


def runtime_environment(workload, cwd, root):
    env = controlled_environment()
    if workload.startswith("blender"):
        libraries = root / (workload + "-libs")
        libraries.mkdir(exist_ok=True)
        for tree in ("src", "extra-libs"):
            for library in (cwd / tree).rglob("*.so*"):
                result = subprocess.run(
                    ["readelf", "-d", str(library)],
                    capture_output=True,
                    text=True,
                    check=True,
                )
                match = re.search(r"\(SONAME\).*\[(.*?)\]", result.stdout)
                if match:
                    name = match.group(1)
                    if "/" in name:
                        raise RuntimeError("invalid SONAME")
                    link = libraries / name
                    if not link.exists():
                        link.symlink_to(library.resolve())
        env["LD_LIBRARY_PATH"] = str(libraries)
    return env


def smoke(workload, output, env, root):
    result = subprocess.run(
        [str(output), "--version"], env=env, capture_output=True, text=True, timeout=30
    )
    record = {
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    if result.returncode:
        raise RuntimeError(f"{workload} runtime smoke failed: {record}")
    if workload == "clang-release":
        source = root / "smoke.c"
        executable = root / "smoke"
        source.write_text("int main(void) { volatile int x=6; return x*7 != 42; }\n")
        subprocess.run(
            [
                str(output),
                "--driver-mode=gcc",
                "-O2",
                str(source),
                "-o",
                str(executable),
            ],
            env=env,
            capture_output=True,
            check=True,
            timeout=30,
        )
        subprocess.run([str(executable)], env=env, check=True, timeout=10)
        executable.unlink()
        source.unlink()
        record["compiled_program_exit"] = 0
    return record


def validate_reused_bytes(command, cwd, output, env):
    """A full link must overwrite stale bytes, including section padding."""
    from bench_manifest import sha256

    expected = sha256(output, fresh=True)
    stat = output.stat()
    remaining = stat.st_size
    poison = b"\xa5" * (1 << 20)
    with output.open("r+b") as destination:
        while remaining:
            block = poison[:min(remaining, len(poison))]
            destination.write(block)
            remaining -= len(block)
    subprocess.run(command, cwd=cwd, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=300)
    final = output.stat()
    if (stat.st_dev, stat.st_ino) != (final.st_dev, final.st_ino):
        raise RuntimeError("poisoned reused output inode was replaced")
    if sha256(output, fresh=True) != expected:
        raise RuntimeError("reused output retains stale bytes or differs from the fresh link")
    return {"sha256": expected, "bytes": stat.st_size, "poisoned_reuse": "passed"}
