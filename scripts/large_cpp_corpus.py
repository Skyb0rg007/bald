"""Pinned large-C++ regression corpus and input-integrity checks."""

import gzip
import json
import os
import shlex
import stat
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bench_manifest import cached_digest, sha256

ARTICLE_WORKLOADS = ("clang-release", "blender-release", "godot-debug", "blender-debug")
# Directory names in the Zenodo artifact, including the README's cross-target rows.
MOLD_WORKLOADS = tuple(
    f"{program}-{mode}"
    for program in ("blender", "clang", "clickhouse", "firefox", "godot",
                    "libmergedlo.so", "pytorch", "tensorflow")
    for mode in ("debug", "release")
) + tuple(f"chrome-{mode}-{arch}" for mode in ("debug", "release")
          for arch in ("x86_64", "arm64")) + ("firefox-debug-arm64",)
WORKLOADS = ARTICLE_WORKLOADS  # Historical import used by archived regression runners.
SUITES = {"mold-readme": MOLD_WORKLOADS, "article": ARTICLE_WORKLOADS}
ARCHIVE_URL = "https://zenodo.org/api/records/21882261/files/bench.tar.gz/content"
ARCHIVE_MD5 = "b0f80c0367464bc93df37dee8582ef9c"
ARCHIVE_BYTES = 27026675752
MOLD_MANIFEST = Path(__file__).parent / "corpora/mold-readme.json.gz"
PINNED_MANIFEST = Path(__file__).parent / "corpora/large-cpp.json.gz"


# Options GNU ld 2.42 rejects that ld.lld takes. The corpus was captured
# with mold's --reproduce, which keeps the build's arguments and accepts both
# dialects, so a response file holding one of these comes from a build that
# linked with ld.lld (Chromium's do). Absence of these options does not
# establish the original linker: GNU-compatible options work with both.
LLD_ONLY_OPTIONS = ("-mllvm", "--color-diagnostics", "--icf=", "--pack-dyn-relocs=",
                    "--lto-", "--thinlto-", "--call-graph-profile-sort",
                    "--no-call-graph-profile-sort", "--gdb-index")


def captured_flavor(rsp):
    """Infer a default driver: ("ld.lld", evidence) for LLD-only options,
    otherwise ("ld", []). The fallback does not prove the original driver."""
    evidence = sorted({
        option for argument in Path(rsp).read_text(errors="replace").split()
        for option in LLD_ONLY_OPTIONS
        if argument == option or (option.endswith(("=", "-")) and argument.startswith(option))
    })
    return ("ld.lld", evidence) if evidence else ("ld", [])


def captured_requires_icf(response):
    """Follow the capture's effective ICF policy, including later overrides."""
    mode = None
    arguments = iter(shlex.split(Path(response).read_text()))
    for argument in arguments:
        if argument.startswith("--icf="):
            mode = argument.partition("=")[2]
        elif argument == "--icf":
            mode = next(arguments, None)
    return mode == "all"


def manifest_path(suite):
    return MOLD_MANIFEST if suite == "mold-readme" else PINNED_MANIFEST


def inventory_name(suite):
    return "bald-mold-readme.json.gz" if suite == "mold-readme" else "bald-corpus.json.gz"


def inventory(root, suite="article", workloads=None):
    result, unhashed = {}, []
    selected = SUITES[suite] if workloads is None else tuple(workloads)
    if not selected or not set(selected) <= set(SUITES[suite]):
        raise ValueError("inventory requires known workloads from the selected suite")
    for workload in selected:
        if not (root / workload / "rsp").is_file():
            raise RuntimeError(f"missing required corpus workload: {workload}")
        for directory, _, names in os.walk(root / workload):
            for name in names:
                path = os.path.join(directory, name)
                metadata = os.stat(path)
                if not stat.S_ISREG(metadata.st_mode):
                    continue
                relative = os.path.relpath(path, root)
                # Unchanged identities reuse verified digests (bench_manifest).
                digest = cached_digest(path, metadata)
                if digest is None:
                    unhashed.append((relative, Path(path)))
                else:
                    result[relative] = digest
    # The rest hash in parallel: hashlib releases the interpreter lock.
    with ThreadPoolExecutor(min(32, os.cpu_count() or 1)) as pool:
        digests = pool.map(sha256, [path for _, path in unhashed])
    result.update((relative, digest) for (relative, _), digest in zip(unhashed, digests))
    return result


def save_inventory(root, suite="article"):
    data = {
        "archive_url": ARCHIVE_URL,
        "archive_md5": ARCHIVE_MD5,
        "archive_bytes": ARCHIVE_BYTES,
        "files": inventory(root, suite),
    }
    (root / inventory_name(suite)).write_bytes(
        gzip.compress(json.dumps(data, sort_keys=True).encode(), mtime=0)
    )
    return data


def verify_inventory(root, suite="article", workloads=None):
    if workloads is not None:
        workloads = tuple(workloads)
    data = json.loads(gzip.decompress((root / inventory_name(suite)).read_bytes()))
    if data["archive_md5"] != ARCHIVE_MD5 or data["archive_bytes"] != ARCHIVE_BYTES:
        raise RuntimeError("incorrect corpus archive identity")
    pinned = json.loads(gzip.decompress(manifest_path(suite).read_bytes()))
    if data != pinned:
        raise RuntimeError("input inventory differs from the pinned corpus")
    expected = data["files"]
    if workloads is not None:
        selected = set(workloads)
        expected = {name: digest for name, digest in expected.items()
                    if name.split("/", 1)[0] in selected}
    if inventory(root, suite, workloads) != expected:
        raise RuntimeError("large-C++ corpus inputs changed; prepare them again")
    return sha256(root / inventory_name(suite), fresh=True)
