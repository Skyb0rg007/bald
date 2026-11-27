"""Shared environment boundary for benchmark and routing subprocesses."""

from __future__ import annotations

import glob
import os
from collections.abc import Iterable


SCRUB_PREFIXES = (
    "BALD_",
    "WILD_",
    "RELD_",
    "RAYON_",
    "OMP_",
    "GOMP_",
    "MALLOC_",
    "MIMALLOC_",
    "JEMALLOC_",
    "KMP_",
    "MOLD_",
    "DYLD_",
    "Malloc",
)
SCRUB_EXACT = {
    "CARGO_MAKEFLAGS",
    "GLIBC_TUNABLES",
    "LD_BIND_NOW",
    "LD_LIBRARY_PATH",
    "LD_PRELOAD",
    "MAKEFLAGS",
    "MFLAGS",
    "NUM_JOBS",
    "RUST_BACKTRACE",
    "RUST_LIB_BACKTRACE",
    "RUST_MIN_STACK",
}


def controlled_environment(preserve: Iterable[str] = ()) -> dict[str, str]:
    """Return a reproducible linker environment, optionally retaining keys."""
    environment = dict(os.environ)
    retained = {key: environment[key] for key in preserve if key in environment}
    for key in tuple(environment):
        if key.startswith(SCRUB_PREFIXES) or key in SCRUB_EXACT:
            environment.pop(key, None)
    # Bald's links leave no slack for relinks unless a command asks: the
    # other linkers' links have none, and older Bald controls left none.
    environment["BALD_INTERNAL_TEST_DEFAULT_INCREMENTAL"] = "0"
    environment.update(retained)
    environment.update(LANG="C", LC_ALL="C", TZ="UTC")
    return environment


def cold_link_environment() -> dict[str, str]:
    """Return the controlled environment with Bald's reuse cache disabled."""
    environment = controlled_environment()
    environment["BALD_CACHE"] = "0"
    return environment


def matching_files(directory: str, pattern: str) -> list[str]:
    return sorted(glob.glob(os.path.join(directory, pattern)))


def thread_environment(environment, threads):
    """Size Bald (`BALD_THREADS`) and other rayon-based linkers alike."""
    environment = dict(environment)
    for key in THREAD_VARIABLES:
        environment.pop(key, None)
    if threads:
        environment.update(dict.fromkeys(THREAD_VARIABLES, str(threads)))
    return environment


THREAD_VARIABLES = ('BALD_THREADS', 'RAYON_NUM_THREADS')


def thread_command(command, threads):
    return [arg.replace('{threads}', str(threads)) for arg in command
            if threads or arg not in ('--threads={threads}', '--thread-count={threads}')]
