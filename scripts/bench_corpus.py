"""Native diagnostic workloads shared by A/B, standings, CPU and perf harnesses."""

from bench_env import matching_files


def workloads(bench, mold_build, *, w10_rsp=None):
    """Return cwd, arguments, non-Bald entry flag, and exit code or 'version'."""
    musl = "/usr/lib/x86_64-linux-musl"
    w10_rsp = w10_rsp if w10_rsp is not None else f"{bench}/rgd/link.rsp"
    return {
        "musl": (
            bench, [f"{musl}/crt1.o", f"{bench}/musl/main.o", f"{musl}/libc.a"],
            False, 42,
        ),
        "w1": (
            f"{bench}/w1",
            matching_files(f"{bench}/w1", "s*.o") + [f"{bench}/w1/main.o"],
            True, 17,
        ),
        "w5": (
            f"{bench}/cpp-dbg",
            [f"{bench}/cpp-dbg/start.cpp.o"] + matching_files(f"{bench}/cpp-dbg", "tu*.cpp.o"),
            True, 26,
        ),
        "w6": (mold_build, [f"@{bench}/mold-link.rsp"], False, "version"),
        "w8": (mold_build, [f"@{bench}/mold-fs-link.rsp"], False, "version"),
        "w10": (bench, [f"@{w10_rsp}"], False, "version"),
    }
