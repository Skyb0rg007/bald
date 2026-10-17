"""Untimed application smoke checks for the large-C++ corpus."""

import hashlib
import os
import platform
import re
import shutil
import struct
import subprocess
from concurrent.futures import ThreadPoolExecutor

from bench_env import controlled_environment


OUTPUT_DIGEST_CHUNK = 16 << 20


def output_digest(path):
    """SHA-256 over the SHA-256 of each 16 MiB chunk, hashed in parallel.

    Outputs are only compared with each other, never with outside digests,
    so the chunked form costs nothing, and it hashes a 10 GB debug output in
    a fifth of a second instead of six.
    """
    with path.open("rb") as source:
        before = os.fstat(source.fileno())
        size = before.st_size

        def chunk(offset):
            data = os.pread(source.fileno(), OUTPUT_DIGEST_CHUNK, offset)
            return hashlib.sha256(data).digest()

        with ThreadPoolExecutor(min(64, os.cpu_count() or 1)) as pool:
            parts = list(pool.map(chunk, range(0, size, OUTPUT_DIGEST_CHUNK)))
        after = os.fstat(source.fileno())
    if (before.st_size, before.st_mtime_ns) != (after.st_size, after.st_mtime_ns):
        raise RuntimeError(f"output changed while it was hashed: {path}")
    return hashlib.sha256(size.to_bytes(8, "little") + b"".join(parts)).hexdigest()


def optional_reference_exports(workload):
    """Known linker-generated export differences in the pinned corpus."""
    names = {"_end", "_edata", "__bss_start"}
    if workload in ("tensorflow-debug", "tensorflow-release"):
        # TensorFlow's version script localizes these boundaries. GNU ld and
        # Mold honor it; LLD 22 synthesizes exported boundaries afterwards.
        # Keep this exception specific to the two audited corpus inputs.
        names |= {"__start_linkarr_upb_AllExts", "__stop_linkarr_upb_AllExts"}
    return names


def elf_identity(output):
    """Compare ABI identity without requiring target execution on this host."""
    with output.open("rb") as source:
        header = source.read(20)
    if (len(header) != 20 or header[:4] != b"\x7fELF"
            or header[4] not in (1, 2) or header[5] not in (1, 2)):
        raise ValueError("unsupported ELF header")
    kind, machine = struct.unpack_from("<HH" if header[5] == 1 else ">HH", header, 16)
    return {"class": header[4], "endianness": header[5], "type": kind, "machine": machine}


def runtime_environment(workload, cwd, root, library_dirs=()):
    env = controlled_environment()
    paths = list(map(str, library_dirs))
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
        # Host libraries the corpus does not bundle (libjack.so.0 on a host
        # without the JACK package) come after the workload's own.
        paths.insert(0, str(libraries))
    if paths:
        env["LD_LIBRARY_PATH"] = os.pathsep.join(paths)
    return env


# Executables whose `--version` runs on the captured inputs. Firefox,
# LibreOffice, PyTorch and TensorFlow outputs are shared libraries whose
# sibling libraries the corpus does not carry; never execute a DSO.
SMOKE_PROGRAMS = ("blender-", "chrome-", "clang-", "clickhouse-", "godot-")
ARM64_QEMU = "qemu-aarch64-static"


def smoke(workload, output, env, root, arm64_runtime=None):
    """Run an output's `--version`, natively or for ARM64 under user-mode QEMU.

    `arm64_runtime` is a root holding the ARM64 libraries the outputs need
    (scripts/fetch-arm64-runtime.sh builds one); QEMU loads them from it.
    """
    identity = elf_identity(output)
    host_machine = {"x86_64": 62, "aarch64": 183}.get(platform.machine())
    runner = []
    if identity["machine"] != host_machine:
        if identity["machine"] != 183 or arm64_runtime is None:
            return {"status": "not-run", "reason": "cross-target output", "elf_identity": identity}
        if shutil.which(ARM64_QEMU) is None:
            return {"status": "not-run", "reason": f"{ARM64_QEMU} unavailable",
                    "elf_identity": identity}
        runner = [ARM64_QEMU, "-L", str(arm64_runtime)]
    if not workload.startswith(SMOKE_PROGRAMS):
        return {"status": "not-run", "reason": "requires application runtime",
                "elf_identity": identity}
    result = subprocess.run(
        [*runner, str(output), "--version"], env=env, capture_output=True, text=True,
        timeout=300 if runner else 30,
    )
    record = {
        "status": "passed" if result.returncode == 0 else "failed",
        "exit_code": result.returncode,
        "stdout": result.stdout,
        "stderr": result.stderr,
    }
    if result.returncode:
        raise RuntimeError(f"{workload} runtime smoke failed: {record}")
    if runner:
        record["emulator"] = runner[0]
    elif workload.startswith("clang-"):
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


def validate_reused_bytes(command, cwd, output, env, *, require_same_inode=True):
    """A full link must overwrite stale bytes, including section padding."""
    poisoned = poison_output(output)
    subprocess.run(command, cwd=cwd, env=env, check=True,
                   stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, timeout=300)
    return check_poisoned(output, poisoned, require_same_inode=require_same_inode)


def poison_output(output):
    """Overwrite a finished output with junk; return what a relink must restore."""
    expected = output_digest(output)
    stat = output.stat()
    remaining = stat.st_size
    poison = b"\xa5" * (1 << 20)
    with output.open("r+b") as destination:
        while remaining:
            block = poison[:min(remaining, len(poison))]
            destination.write(block)
            remaining -= len(block)
    return expected, stat


def check_poisoned(output, poisoned, *, require_same_inode=True):
    """After a relink over `poison_output`, the output must be restored exactly."""
    expected, stat = poisoned
    final = output.stat()
    retained = (stat.st_dev, stat.st_ino) == (final.st_dev, final.st_ino)
    if require_same_inode and not retained:
        raise RuntimeError("poisoned reused output inode was replaced")
    if output_digest(output) != expected:
        raise RuntimeError("reused output retains stale bytes or differs from the fresh link")
    return {"digest": expected, "bytes": stat.st_size, "poisoned_reuse": "passed",
            "inode_retained": retained}
