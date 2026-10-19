#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check that a cached Cargo LTO build process uses the active checkout.

Requires the LLVM SDK used by normal Cargo builds. Use --revision with
--expect-failure to reproduce the old embedded-source-path bug.
"""

import argparse
import os
from pathlib import Path
import subprocess
import tempfile


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--revision", default="HEAD")
    parser.add_argument("--expect-failure", action="store_true")
    args = parser.parse_args()
    root = Path(__file__).resolve().parent.parent
    host = subprocess.check_output(["rustc", "-vV"], text=True)
    host = next(line.removeprefix("host: ") for line in host.splitlines()
                if line.startswith("host: "))
    with tempfile.TemporaryDirectory(prefix="bald-lto-source-relocation-") as scratch:
        scratch = Path(scratch)
        checkout = scratch / "checkout"
        target = scratch / "target"
        env = dict(os.environ, CARGO_TARGET_DIR=str(target))
        try:
            subprocess.run(["git", "worktree", "add", "--detach", str(checkout),
                            args.revision], cwd=root, check=True)
            subprocess.run(["cargo", "build", "--locked", "-p", "bald-lto-built"],
                           cwd=checkout, env=env, check=True)
            cached = list(target.glob("debug/build/bald-lto-built-*/build-script-build"))
            if len(cached) != 1:
                raise RuntimeError(f"Expected one cached build process, found {len(cached)}")
            subprocess.run(["git", "worktree", "remove", "--force", str(checkout)],
                           cwd=root, check=True)
            output = scratch / "output"
            output.mkdir()
            env.update(CARGO_MANIFEST_DIR=str(root / "crates/bald-lto-built"),
                       OUT_DIR=str(output), HOST=host, TARGET=host)
            result = subprocess.run([str(cached[0])], cwd=root, env=env,
                                    text=True, stdout=subprocess.PIPE,
                                    stderr=subprocess.STDOUT)
            print(result.stdout, end="")
            if args.expect_failure:
                if (result.returncode == 0 or str(checkout) not in result.stdout
                        or "no such file or directory" not in result.stdout):
                    raise RuntimeError("Did not reproduce a deleted source path")
                print("PASS: baseline reproduced deleted-checkout source paths")
            else:
                result.check_returncode()
                if not list(output.glob("*bald-lto-*")):
                    raise RuntimeError("The relocated process did not build the LTO helper")
                print("PASS: cached process built and verified the helper in the active checkout")
        finally:
            if checkout.exists():
                subprocess.run(["git", "worktree", "remove", "--force", str(checkout)],
                               cwd=root, check=True)


if __name__ == "__main__":
    main()
