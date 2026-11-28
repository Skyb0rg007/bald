#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check one library release, then dry-run Cargo publishing unless --publish is set."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import tomllib
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "bald-release-check/1.0 (https://github.com/kevinheavey/bald)"


class ReleaseError(Exception):
    pass


def workspace_package(root, cargo, name):
    output = subprocess.check_output(
        [cargo, "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=root, text=True,
    )
    metadata = json.loads(output)
    members = set(metadata["workspace_members"])
    package = next((p for p in metadata["packages"]
                    if p["id"] in members and p["name"] == name), None)
    if package is None:
        raise ReleaseError(f"{name!r} is not an exact workspace package name")
    if package["publish"] is not None and "crates-io" not in package["publish"]:
        raise ReleaseError(f"{name} is not publishable to crates.io")
    if not any(set(t["kind"]) & {"lib", "rlib", "proc-macro"}
               for t in package["targets"]):
        raise ReleaseError(f"{name} has no Rust library API for cargo-semver-checks")
    manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
    if not isinstance(manifest["package"]["version"], str):
        raise ReleaseError(f"{name} must declare its own version, without workspace inheritance")
    return package


def registry_crate(name):
    url = "https://crates.io/api/v1/crates/" + urllib.parse.quote(name, safe="")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    try:
        with urllib.request.urlopen(request, timeout=30) as response:
            document = json.load(response)
    except urllib.error.HTTPError as error:
        status = error.code
        error.close()
        if status == 404:
            return None
        raise ReleaseError(f"crates.io lookup failed: HTTP {status}; release stopped") from error
    except (urllib.error.URLError, TimeoutError, json.JSONDecodeError) as error:
        raise ReleaseError(f"crates.io lookup failed; release stopped: {error}") from error
    versions = document.get("versions") if isinstance(document, dict) else None
    if not isinstance(versions, list) or not versions or not all(
        isinstance(v, dict) and isinstance(v.get("num"), str) for v in versions
    ):
        raise ReleaseError("crates.io returned no usable version history; release stopped")
    return versions


def toolchain(rust_version):
    """The rustup toolchain for a declared minimum: 1.88 means 1.88.0."""
    return rust_version if rust_version.count(".") == 2 else rust_version + ".0"


def check_rust_version(package, root):
    """Build the library with its declared minimum Rust, which nothing else checks."""
    version = package.get("rust_version")
    if not version:
        raise ReleaseError(f"{package['name']} declares no rust-version")
    with tempfile.TemporaryDirectory(prefix="bald-msrv-") as target:
        run(["rustup", "run", toolchain(version), "cargo", "check", "--locked", "--lib",
             "--package", package["name"], "--target-dir", target], root)


def run(command, root):
    print("Running:", " ".join(command), flush=True)
    subprocess.run(command, cwd=root, check=True)


def release(args, root=ROOT):
    cargo = os.environ.get("CARGO", "cargo")
    package = workspace_package(root, cargo, args.package)
    versions = registry_crate(package["name"])
    if versions is None:
        if package["version"] != "1.0.0":
            raise ReleaseError("First publication must be version 1.0.0")
        print(f"{args.package}: first 1.0.0 release establishes its API baseline", flush=True)
        check_rust_version(package, root)
    else:
        if any(v["num"] == package["version"] for v in versions):
            raise ReleaseError(f"{args.package} {package['version']} is already published; bump this crate's version")
        check_rust_version(package, root)
        # The tool selects the registry baseline and derives the allowed API
        # changes from this crate's version bump. No workspace-wide override.
        groups = ["--default-features"]
        if package["features"]:
            groups += ["--all-features", "--only-explicit-features"]
        for target in dict.fromkeys(args.target or [None]):
            for group in groups:
                command = [cargo, "semver-checks", "--manifest-path", str(root / "Cargo.toml"),
                           "--package", package["name"], group]
                if target:
                    command += ["--target", target]
                run(command, root)
    command = [cargo, "publish", "--locked", "--registry", "crates-io",
               "--package", package["name"]]
    if not args.publish:
        command.append("--dry-run")
    if args.allow_dirty:
        command.append("--allow-dirty")
    run(command, root)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", help="One exact workspace library package name")
    parser.add_argument("--target", action="append", default=[],
                        help="Rust API target to check; repeat for multiple targets (default: host)")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="Forward Cargo's permission to package uncommitted changes")
    parser.add_argument("--publish", action="store_true",
                        help="Upload after all checks pass; default is a Cargo publish dry run")
    args = parser.parse_args(argv)
    try:
        release(args)
    except (ReleaseError, subprocess.CalledProcessError, OSError, ValueError, KeyError) as error:
        print(f"Release check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
