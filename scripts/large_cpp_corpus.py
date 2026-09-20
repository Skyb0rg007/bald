"""Pinned large-C++ regression corpus and input-integrity checks."""

import gzip
import json
from pathlib import Path

from bench_manifest import sha256

WORKLOADS = ("clang-release", "blender-release", "godot-debug", "blender-debug")
ARCHIVE_URL = "https://zenodo.org/api/records/21882261/files/bench.tar.gz/content"
ARCHIVE_MD5 = "b0f80c0367464bc93df37dee8582ef9c"
ARCHIVE_BYTES = 27026675752
PINNED_MANIFEST = Path(__file__).parent / "corpora/large-cpp.json.gz"


def inventory(root):
    result = {}
    for workload in WORKLOADS:
        if not (root / workload / "rsp").is_file():
            raise RuntimeError(f"missing required corpus workload: {workload}")
        for path in sorted((root / workload).rglob("*")):
            if path.is_file():
                result[str(path.relative_to(root))] = sha256(path, fresh=True)
    return result


def save_inventory(root):
    data = {
        "archive_url": ARCHIVE_URL,
        "archive_md5": ARCHIVE_MD5,
        "archive_bytes": ARCHIVE_BYTES,
        "files": inventory(root),
    }
    (root / "bald-corpus.json.gz").write_bytes(
        gzip.compress(json.dumps(data, sort_keys=True).encode(), mtime=0)
    )
    return data


def verify_inventory(root):
    data = json.loads(gzip.decompress((root / "bald-corpus.json.gz").read_bytes()))
    if data["archive_md5"] != ARCHIVE_MD5 or data["archive_bytes"] != ARCHIVE_BYTES:
        raise RuntimeError("incorrect corpus archive identity")
    pinned = json.loads(gzip.decompress(PINNED_MANIFEST.read_bytes()))
    if data != pinned:
        raise RuntimeError("input inventory differs from the pinned corpus")
    if inventory(root) != data["files"]:
        raise RuntimeError("large-C++ corpus inputs changed; prepare them again")
    return sha256(root / "bald-corpus.json.gz", fresh=True)
