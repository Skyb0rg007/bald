#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Store exact LLVM profiles as deterministic gzip; materialize an ignored cache."""

import argparse
import gzip
import os
import tempfile
from pathlib import Path


def replace_bytes(path: Path, data: bytes) -> None:
    if path.is_file() and path.read_bytes() == data:
        return
    descriptor, temporary = tempfile.mkstemp(prefix=f'.{path.name}.', dir=path.parent)
    try:
        with os.fdopen(descriptor, 'wb') as output:
            output.write(data)
        os.replace(temporary, path)
    finally:
        Path(temporary).unlink(missing_ok=True)


def pack(source: Path, archive: Path) -> None:
    # An empty filename and fixed timestamp make identical inputs reproducible.
    import io
    output = io.BytesIO()
    with gzip.GzipFile(filename='', mode='wb', fileobj=output, mtime=0, compresslevel=9) as stream:
        stream.write(source.read_bytes())
    replace_bytes(archive, output.getvalue())


def unpack(archive: Path, destination: Path) -> None:
    # Validate the entire gzip stream/CRC before replacing any existing cache.
    replace_bytes(destination, gzip.decompress(archive.read_bytes()))


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('pack', 'unpack'))
    parser.add_argument('source', type=Path)
    parser.add_argument('destination', type=Path)
    args = parser.parse_args()
    (pack if args.action == 'pack' else unpack)(args.source, args.destination)


if __name__ == '__main__':
    main()
