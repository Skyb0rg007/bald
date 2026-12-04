#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check one library release, or every crate in dependency order with --all, then
dry-run Cargo publishing unless --publish is set."""

import argparse
import datetime
import email.utils
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parents[1]
USER_AGENT = "bald-release-check/1.0 (https://github.com/kevinheavey/bald)"


class ReleaseError(Exception):
    pass


def workspace_packages(root, cargo):
    output = subprocess.check_output(
        [cargo, "metadata", "--locked", "--no-deps", "--format-version", "1"],
        cwd=root, text=True,
    )
    metadata = json.loads(output)
    members = set(metadata["workspace_members"])
    return [p for p in metadata["packages"] if p["id"] in members]


def publishable(package):
    return package["publish"] is None or "crates-io" in package["publish"]


def has_library(package):
    return any(set(t["kind"]) & {"lib", "rlib", "proc-macro"} for t in package["targets"])


def check_manifest(package):
    manifest = tomllib.loads(Path(package["manifest_path"]).read_text())
    if not isinstance(manifest["package"]["version"], str):
        raise ReleaseError(f"{package['name']} must declare its own version, without workspace inheritance")


def workspace_package(root, cargo, name):
    package = next((p for p in workspace_packages(root, cargo) if p["name"] == name), None)
    if package is None:
        raise ReleaseError(f"{name!r} is not an exact workspace package name")
    if not publishable(package):
        raise ReleaseError(f"{name} is not publishable to crates.io")
    if not has_library(package):
        raise ReleaseError(f"{name} has no Rust library API for cargo-semver-checks")
    check_manifest(package)
    return package


def registry_dependencies(package, names):
    """First-party dependencies the published manifest keeps: normal and build
    ones, and dev-dependencies with a version (path-only ones are stripped)."""
    return {d["name"] for d in package["dependencies"]
            if d["name"] in names and (d["kind"] in (None, "build") or d["req"] != "*")}


def publish_order(packages):
    """Publishable workspace crates, each after the first-party crates it needs."""
    names = {p["name"] for p in packages}
    remaining = {p["name"]: p for p in packages if publishable(p)}
    blocked = sorted(n for n, p in remaining.items()
                     if registry_dependencies(p, names) - remaining.keys())
    if blocked:
        raise ReleaseError(f"{blocked[0]} depends on a crate that is not publishable")
    order, done = [], set()
    while remaining:
        ready = sorted(n for n, p in remaining.items() if registry_dependencies(p, names) <= done)
        if not ready:
            raise ReleaseError(f"dependency cycle among {sorted(remaining)[:3]}")
        for name in ready:
            order.append(remaining.pop(name))
        done.update(ready)
    return order


def outside_prerequisites(packages):
    """First-party crates outside the workspace, such as the rayon forks, that a
    workspace crate needs from the registry: {name: requirement}."""
    names = {p["name"] for p in packages}
    return {d["name"]: d["req"] for p in packages if publishable(p) for d in p["dependencies"]
            if d["name"].startswith("bald-") and d["name"] not in names and d["kind"] in (None, "build")}


LOOKUP_ATTEMPTS = 5
LOOKUP_RETRY_SECONDS = 60


def registry_crate(name, sleep=time.sleep):
    """The crate's published versions, or None if crates.io has never seen it.
    A timeout, lost connection or server error is retried a few times, a minute
    apart, so a network blip does not stop a days-long batch."""
    url = "https://crates.io/api/v1/crates/" + urllib.parse.quote(name, safe="")
    request = urllib.request.Request(url, headers={"User-Agent": USER_AGENT})
    for attempt in range(1, LOOKUP_ATTEMPTS + 1):
        try:
            with urllib.request.urlopen(request, timeout=30) as response:
                document = json.load(response)
            break
        except urllib.error.HTTPError as error:
            status = error.code
            error.close()
            if status == 404:
                return None
            if status < 500 or attempt == LOOKUP_ATTEMPTS:
                raise ReleaseError(f"crates.io lookup failed: HTTP {status}; release stopped") from error
            reason = f"HTTP {status}"
        except (urllib.error.URLError, TimeoutError) as error:
            if attempt == LOOKUP_ATTEMPTS:
                raise ReleaseError(f"crates.io lookup failed; release stopped: {error}") from error
            reason = str(error)
        except json.JSONDecodeError as error:
            raise ReleaseError(f"crates.io lookup failed; release stopped: {error}") from error
        print(f"crates.io lookup for {name} failed ({reason}); retrying in {LOOKUP_RETRY_SECONDS} s", flush=True)
        sleep(LOOKUP_RETRY_SECONDS)
    versions = document.get("versions") if isinstance(document, dict) else None
    if not isinstance(versions, list) or not versions or not all(
        isinstance(v, dict) and isinstance(v.get("num"), str) for v in versions
    ):
        raise ReleaseError("crates.io returned no usable version history; release stopped")
    return versions


def toolchain(rust_version):
    """The rustup toolchain for a declared minimum: 1.88 means 1.88.0."""
    return rust_version if rust_version.count(".") == 2 else rust_version + ".0"


def check_rust_version(package, root, targets=None):
    """Build the crate with its declared minimum Rust, which nothing else checks.
    `targets` maps each toolchain to a build directory reused across a batch."""
    version = package.get("rust_version")
    if not version:
        raise ReleaseError(f"{package['name']} declares no rust-version")
    kind = "--lib" if has_library(package) else "--bins"
    def check(target):
        run(["rustup", "run", toolchain(version), "cargo", "check", "--locked", kind,
             "--package", package["name"], "--target-dir", target], root)
    if targets is None:
        with tempfile.TemporaryDirectory(prefix="bald-msrv-") as target:
            check(target)
    else:
        check(targets.setdefault(toolchain(version), tempfile.mkdtemp(prefix="bald-msrv-")))


def run(command, root):
    print("Running:", " ".join(command), flush=True)
    subprocess.run(command, cwd=root, check=True)


def release(args, root=ROOT):
    cargo = os.environ.get("CARGO", "cargo")
    package = workspace_package(root, cargo, args.package)
    release_package(package, registry_crate(package["name"]), args, root, cargo, run)


def release_package(package, versions, args, root, cargo, upload, targets=None):
    name = package["name"]
    if versions is None:
        # A library's first version is its API baseline. A binary-only crate
        # has none, and keeps the version its released binaries carry.
        if has_library(package) and package["version"] != "1.0.0":
            raise ReleaseError(f"{name}: first publication must be version 1.0.0")
        print(f"{name}: first 1.0.0 release establishes its API baseline", flush=True)
        check_rust_version(package, root, targets)
    else:
        if any(v["num"] == package["version"] for v in versions):
            raise ReleaseError(f"{name} {package['version']} is already published; bump this crate's version")
        if not has_library(package):
            raise ReleaseError(f"{name} has no Rust library API for cargo-semver-checks")
        check_rust_version(package, root, targets)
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
    upload(command, root)


RATE_LIMITED = re.compile(r"429|too many (new )?(crates|requests)", re.IGNORECASE)
RETRY_AFTER = re.compile(r"try again after ([^.]+?(?:GMT|UTC|[+-]\d{4}))", re.IGNORECASE)


def retry_delay(output, now):
    """Seconds to wait before retrying a publish crates.io rate-limited, or None
    if the failure was something else."""
    if not RATE_LIMITED.search(output):
        return None
    match = RETRY_AFTER.search(output)
    if match:
        try:
            when = email.utils.parsedate_to_datetime(match.group(1))
            return max(0.0, (when - now).total_seconds()) + 5
        except (TypeError, ValueError):
            pass
    return 600.0


def upload_waiting(command, root, sleep=time.sleep, clock=None):
    """Run a publish, waiting out crates.io's rate limit and retrying."""
    while True:
        print("Running:", " ".join(command), flush=True)
        result = subprocess.run(command, cwd=root, capture_output=True, text=True)
        sys.stdout.write(result.stdout)
        sys.stderr.write(result.stderr)
        if result.returncode == 0:
            return
        now = clock() if clock else datetime.datetime.now(datetime.timezone.utc)
        delay = retry_delay(result.stdout + result.stderr, now)
        if delay is None:
            raise subprocess.CalledProcessError(result.returncode, command)
        print(f"crates.io rate limit: retrying in {round(delay)} s", flush=True)
        sleep(delay)


def release_all(args, root=ROOT, pause=1.0):
    """Release every publishable crate not yet on crates.io, in dependency order.
    A dry run can only check crates whose dependencies are already published."""
    cargo = os.environ.get("CARGO", "cargo")
    packages = workspace_packages(root, cargo)
    for name, requirement in sorted(outside_prerequisites(packages).items()):
        if registry_crate(name) is None:
            raise ReleaseError(f"publish {name} ({requirement}) first; see scripts/README.md")
        time.sleep(pause)
    names = {p["name"] for p in packages}
    published, waiting, targets = set(), [], {}
    upload = upload_waiting if args.publish else run
    released = 0
    for package in publish_order(packages):
        if args.limit is not None and released >= args.limit:
            print(f"Stopped after {released} crates (--limit); rerun to continue", flush=True)
            break
        check_manifest(package)
        versions = registry_crate(package["name"])
        time.sleep(pause)  # crates.io asks API clients for at most one request a second
        if versions is not None and any(v["num"] == package["version"] for v in versions):
            published.add(package["name"])
            continue
        if not args.publish and not registry_dependencies(package, names) <= published:
            waiting.append(package["name"])
            continue
        release_package(package, versions, args, root, cargo, upload, targets)
        released += 1
        if args.publish:
            published.add(package["name"])
    if waiting:
        print(f"{len(waiting)} crates wait for unpublished dependencies, starting with {waiting[0]}", flush=True)


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("package", nargs="?", help="One exact workspace library package name")
    parser.add_argument("--all", action="store_true",
                        help="Every publishable crate not yet on crates.io, in dependency order")
    parser.add_argument("--limit", type=int, metavar="N",
                        help="With --all, stop after releasing N crates; a rerun continues")
    parser.add_argument("--target", action="append", default=[],
                        help="Rust API target to check; repeat for multiple targets (default: host)")
    parser.add_argument("--allow-dirty", action="store_true",
                        help="Forward Cargo's permission to package uncommitted changes")
    parser.add_argument("--publish", action="store_true",
                        help="Upload after all checks pass; default is a Cargo publish dry run")
    args = parser.parse_args(argv)
    if bool(args.package) == args.all:
        parser.error("name one package, or pass --all")
    if args.limit is not None and (not args.all or args.limit < 1):
        parser.error("--limit needs --all and a positive number")
    try:
        release_all(args) if args.all else release(args)
    except (ReleaseError, subprocess.CalledProcessError, OSError, ValueError, KeyError) as error:
        print(f"Release check failed: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
