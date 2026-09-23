"""Pinned large-C++ regression corpus and input-integrity checks."""

import gzip
import json
import os
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

from bench_manifest import sha256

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


def manifest_path(suite):
    return MOLD_MANIFEST if suite == "mold-readme" else PINNED_MANIFEST


def inventory_name(suite):
    return "bald-mold-readme.json.gz" if suite == "mold-readme" else "bald-corpus.json.gz"


def inventory(root, suite="article"):
    paths = []
    for workload in SUITES[suite]:
        if not (root / workload / "rsp").is_file():
            raise RuntimeError(f"missing required corpus workload: {workload}")
        paths += [path for path in sorted((root / workload).rglob("*")) if path.is_file()]
    # Unchanged identities reuse verified digests (bench_manifest). Files
    # hash in parallel: hashlib releases the interpreter lock.
    with ThreadPoolExecutor(min(32, os.cpu_count() or 1)) as pool:
        digests = pool.map(sha256, paths)
    return {str(path.relative_to(root)): digest for path, digest in zip(paths, digests)}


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


def verify_inventory(root, suite="article"):
    data = json.loads(gzip.decompress((root / inventory_name(suite)).read_bytes()))
    if data["archive_md5"] != ARCHIVE_MD5 or data["archive_bytes"] != ARCHIVE_BYTES:
        raise RuntimeError("incorrect corpus archive identity")
    pinned = json.loads(gzip.decompress(manifest_path(suite).read_bytes()))
    if data != pinned:
        raise RuntimeError("input inventory differs from the pinned corpus")
    if inventory(root, suite) != data["files"]:
        raise RuntimeError("large-C++ corpus inputs changed; prepare them again")
    return sha256(root / inventory_name(suite), fresh=True)
