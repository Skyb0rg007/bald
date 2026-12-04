#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Exercise publication boundaries; also run real API-break probes when installed."""

import argparse
import datetime
import io
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile
import tomllib
import unittest
from unittest import mock
import urllib.error

from script_support import load_script

CHECKER = load_script("publish-crate.py", "publish_crate_under_test")


class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.manifest = self.root / "Cargo.toml"
        self.manifest.write_text('[package]\nname = "example"\nversion = "1.0.0"\n')
        self.package = {
            "id": "example-id", "name": "example", "version": "1.0.1",
            "manifest_path": str(self.manifest), "publish": None,
            "targets": [{"kind": ["lib"]}], "features": {}, "rust_version": "1.88",
        }
        self.args = argparse.Namespace(package="example", target=[],
                                       publish=False, allow_dirty=False)

    def release(self, versions, fail_at=None):
        commands = []

        def run(command, root):
            self.assertEqual(root, self.root)
            commands.append(command)
            if fail_at == len(commands):
                raise subprocess.CalledProcessError(100, command)

        with mock.patch.object(CHECKER, "workspace_package", return_value=self.package), \
             mock.patch.object(CHECKER, "registry_crate", return_value=versions), \
             mock.patch.object(CHECKER, "run", side_effect=run):
            try:
                CHECKER.release(self.args, self.root)
            finally:
                self.commands = commands
        return commands

    def test_first_release_establishes_baseline_and_only_dry_runs(self):
        self.package["version"] = "1.0.0"
        commands = self.release(None)
        self.assertEqual(len(commands), 2)
        self.assertEqual(commands[0][:5], ["rustup", "run", "1.88.0", "cargo", "check"])
        self.assertEqual(commands[1][1], "publish")
        self.assertIn("--dry-run", commands[1])
        self.assertEqual(commands[1][-3:-1], ["--package", "example"])

    def test_first_release_requires_one_zero_zero(self):
        with self.assertRaisesRegex(CHECKER.ReleaseError, "1.0.0"):
            self.release(None)
        self.assertEqual(self.commands, [])

    def test_binary_only_first_release_keeps_its_version(self):
        self.package["targets"] = [{"kind": ["bin"]}]
        commands = self.release(None)
        self.assertEqual(commands[-1][1], "publish")

    def test_existing_release_checks_only_selected_package_then_dry_runs(self):
        commands = self.release([{"num": "1.0.0"}])
        self.assertEqual([c[1] for c in commands], ["run", "semver-checks", "publish"])
        self.assertIn("--default-features", commands[1])
        self.assertIn("--dry-run", commands[-1])
        for command in commands:
            self.assertNotIn("--workspace", command)
            self.assertEqual(command[command.index("--package") + 1], "example")

    def test_already_published_version_is_rejected_even_when_yanked(self):
        with self.assertRaisesRegex(CHECKER.ReleaseError, "already published"):
            self.release([{"num": "1.0.1", "yanked": True}])
        self.assertEqual(self.commands, [])

    def test_semver_failure_prevents_upload_even_with_publish_requested(self):
        self.args.publish = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.release([{"num": "1.0.0"}], fail_at=2)
        self.assertEqual([c[1] for c in self.commands], ["run", "semver-checks"])

    def test_rust_version_failure_prevents_every_later_step(self):
        self.args.publish = True
        with self.assertRaises(subprocess.CalledProcessError):
            self.release([{"num": "1.0.0"}], fail_at=1)
        self.assertEqual([c[1] for c in self.commands], ["run"])

    def test_a_declared_rust_version_is_required(self):
        del self.package["rust_version"]
        with self.assertRaisesRegex(CHECKER.ReleaseError, "rust-version"):
            self.release([{"num": "1.0.0"}])
        self.assertEqual(self.commands, [])

    def test_two_part_versions_name_their_first_release(self):
        self.assertEqual(CHECKER.toolchain("1.88"), "1.88.0")
        self.assertEqual(CHECKER.toolchain("1.88.2"), "1.88.2")

    def test_publish_is_explicit_and_runs_after_the_check(self):
        self.args.publish = True
        commands = self.release([{"num": "1.0.0"}])
        self.assertEqual(commands[-1][1], "publish")
        self.assertNotIn("--dry-run", commands[-1])
        self.assertEqual(commands[1][1], "semver-checks")

    def test_features_and_targets_all_finish_before_publishing(self):
        self.args.target = ["x86_64-unknown-linux-gnu", "aarch64-apple-darwin"]
        self.package["features"] = {"default": ["cli"], "cli": []}
        commands = self.release([{"num": "1.0.0"}])
        self.assertEqual(len(commands), 8)
        self.assertTrue(all(c[1] == "semver-checks" for c in commands[1:-1]))
        for target in self.args.target:
            matching = [c for c in commands[1:-1] if c[c.index("--target") + 1] == target]
            self.assertEqual(len(matching), 3)
        with self.assertRaises(subprocess.CalledProcessError):
            self.release([{"num": "1.0.0"}], fail_at=5)
        self.assertFalse(any(c[1] == "publish" for c in self.commands))

    def test_allow_dirty_is_explicit(self):
        self.args.allow_dirty = True
        self.assertIn("--allow-dirty", self.release([{"num": "1.0.0"}])[-1])

    def metadata_package(self, name="example"):
        metadata = {"workspace_members": ["example-id"], "packages": [self.package]}
        with mock.patch.object(subprocess, "check_output", return_value=json.dumps(metadata)):
            return CHECKER.workspace_package(self.root, "cargo", name)

    def test_exact_workspace_name_required(self):
        self.assertEqual(self.metadata_package()["name"], "example")
        with self.assertRaises(CHECKER.ReleaseError):
            self.metadata_package("*")
        with self.assertRaises(CHECKER.ReleaseError):
            self.metadata_package("outside-workspace")

    def test_nonpublishable_and_binary_only_packages_are_rejected(self):
        self.package["publish"] = []
        with self.assertRaises(CHECKER.ReleaseError):
            self.metadata_package()
        self.package["publish"] = None
        self.package["targets"] = [{"kind": ["bin"]}]
        with self.assertRaises(CHECKER.ReleaseError):
            self.metadata_package()

    def test_shared_workspace_versions_are_rejected(self):
        self.manifest.write_text('[package]\nname = "example"\nversion.workspace = true\n')
        with self.assertRaisesRegex(CHECKER.ReleaseError, "own version"):
            self.metadata_package()


def batch_package(root, name, deps=(), publish=None, version="1.0.0"):
    manifest = root / name / "Cargo.toml"
    manifest.parent.mkdir(parents=True, exist_ok=True)
    manifest.write_text(f'[package]\nname = "{name}"\nversion = "{version}"\n')
    return {
        "id": name, "name": name, "version": version, "manifest_path": str(manifest),
        "publish": publish, "targets": [{"kind": ["lib"]}], "features": {},
        "rust_version": "1.97",
        "dependencies": [{"name": d, "kind": kind, "req": req} for d, kind, req in deps],
    }


class BatchTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)

    def package(self, name, deps=(), **kwargs):
        return batch_package(self.root, name, deps, **kwargs)

    def test_order_puts_each_dependency_first_including_versioned_dev_dependencies(self):
        packages = [
            self.package("top", [("middle", None, "^1.0.0")]),
            self.package("middle", [("base", "build", "^1.0.0"), ("tested", "dev", "^1.0.0"),
                                    ("path-only", "dev", "*")]),
            self.package("tested"), self.package("base"),
            self.package("path-only", [("top", None, "^1.0.0")]),
        ]
        order = [p["name"] for p in CHECKER.publish_order(packages)]
        for before, after in [("base", "middle"), ("tested", "middle"), ("middle", "top"),
                              ("top", "path-only")]:
            self.assertLess(order.index(before), order.index(after))

    def test_order_rejects_cycles_and_unpublishable_dependencies(self):
        with self.assertRaisesRegex(CHECKER.ReleaseError, "cycle"):
            CHECKER.publish_order([self.package("a", [("b", None, "^1")]),
                                   self.package("b", [("a", None, "^1")])])
        with self.assertRaisesRegex(CHECKER.ReleaseError, "not publishable"):
            CHECKER.publish_order([self.package("a", [("support", None, "^1")]),
                                   self.package("support", publish=[])])
        # A publish=false crate is fine as a path-only dev-dependency.
        order = CHECKER.publish_order([self.package("a", [("support", "dev", "*")]),
                                       self.package("support", publish=[])])
        self.assertEqual([p["name"] for p in order], ["a"])

    def test_outside_first_party_crates_are_prerequisites(self):
        packages = [self.package("bald-a", [("bald-rayon", None, "^1.12.0"),
                                            ("anyhow", None, "^1"), ("bald-b", None, "^1")]),
                    self.package("bald-b", [("bald-rayon-core", "dev", "^1.13")])]
        self.assertEqual(CHECKER.outside_prerequisites(packages), {"bald-rayon": "^1.12.0"})

    def test_retry_delay_reads_crates_io_time(self):
        now = datetime.datetime(2026, 11, 29, 10, 0, tzinfo=datetime.timezone.utc)
        limited = ("the remote server responded with an error (status 429 Too Many Requests): "
                   "You have published too many new crates in a short period of time. "
                   "Please try again after Sun, 29 Nov 2026 10:10:00 GMT or email help@crates.io")
        self.assertEqual(CHECKER.retry_delay(limited, now), 605)
        self.assertEqual(CHECKER.retry_delay("status 429 Too Many Requests", now), 600)
        self.assertIsNone(CHECKER.retry_delay("error: failed to verify package tarball", now))

    def test_upload_waits_out_the_rate_limit_then_retries(self):
        results = [subprocess.CompletedProcess([], 101, "", "status 429 Too Many Requests"),
                   subprocess.CompletedProcess([], 0, "", "")]
        sleeps = []
        with mock.patch.object(CHECKER.subprocess, "run", side_effect=results) as run:
            CHECKER.upload_waiting(["cargo", "publish"], self.root, sleep=sleeps.append)
        self.assertEqual(run.call_count, 2)
        self.assertEqual(sleeps, [600.0])
        failure = [subprocess.CompletedProcess([], 101, "", "error: invalid manifest")]
        with mock.patch.object(CHECKER.subprocess, "run", side_effect=failure):
            with self.assertRaises(subprocess.CalledProcessError):
                CHECKER.upload_waiting(["cargo", "publish"], self.root, sleep=sleeps.append)

    def batch(self, packages, registry, publish=False, limit=None):
        args = argparse.Namespace(package=None, all=True, target=[], publish=publish, allow_dirty=False, limit=limit)
        commands = []
        upload = lambda command, root: commands.append(command)
        with mock.patch.object(CHECKER, "workspace_packages", return_value=packages), \
             mock.patch.object(CHECKER, "registry_crate", side_effect=lambda n: registry.get(n)), \
             mock.patch.object(CHECKER, "run", side_effect=upload), \
             mock.patch.object(CHECKER, "upload_waiting", side_effect=upload):
            CHECKER.release_all(args, self.root, pause=0)
        return [(c[c.index("--package") + 1], "dry-run" if "--dry-run" in c else c[1] if c[0] != "rustup" else "msrv")
                for c in commands]

    def test_dry_run_checks_only_crates_whose_dependencies_are_published(self):
        packages = [self.package("done"), self.package("ready", [("done", None, "^1")]),
                    self.package("later", [("ready", None, "^1")])]
        steps = self.batch(packages, {"done": [{"num": "1.0.0"}]})
        self.assertEqual(steps, [("ready", "msrv"), ("ready", "dry-run")])

    def test_publish_goes_through_every_unpublished_crate_in_order(self):
        packages = [self.package("later", [("ready", None, "^1")]), self.package("ready")]
        steps = self.batch(packages, {}, publish=True)
        self.assertEqual(steps, [("ready", "msrv"), ("ready", "publish"),
                                 ("later", "msrv"), ("later", "publish")])

    def test_limit_stops_after_that_many_releases_and_skips_published_ones(self):
        packages = [self.package("done"), self.package("first", [("done", None, "^1")]),
                    self.package("second", [("first", None, "^1")]), self.package("third")]
        steps = self.batch(packages, {"done": [{"num": "1.0.0"}]}, publish=True, limit=2)
        self.assertEqual([name for name, step in steps if step == "publish"], ["third", "first"])

    def test_limit_needs_all_and_a_positive_number(self):
        for argv in (["bald-error", "--limit", "2"], ["--all", "--limit", "0"]):
            with self.assertRaises(SystemExit), mock.patch("sys.stderr"):
                CHECKER.main(argv)

    def test_missing_outside_prerequisite_stops_before_anything_runs(self):
        packages = [self.package("bald-a", [("bald-rayon", None, "^1.12.0")])]
        with self.assertRaisesRegex(CHECKER.ReleaseError, "publish bald-rayon"):
            self.batch(packages, {}, publish=True)


class RegistryTests(unittest.TestCase):
    def test_only_not_found_counts_as_first_publication(self):
        for code in [404, 403, 429, 500]:
            error = urllib.error.HTTPError("https://crates.io/", code, "failure", {}, None)
            with mock.patch.object(CHECKER.urllib.request, "urlopen", side_effect=error):
                if code == 404:
                    self.assertIsNone(CHECKER.registry_crate("example"))
                else:
                    waits = []
                    with self.assertRaises(CHECKER.ReleaseError):
                        CHECKER.registry_crate("example", sleep=waits.append)
                    # Only a server error is worth retrying.
                    self.assertEqual(len(waits), CHECKER.LOOKUP_ATTEMPTS - 1 if code == 500 else 0)

    def test_network_failure_stops_release_after_retries(self):
        waits = []
        with mock.patch.object(CHECKER.urllib.request, "urlopen",
                               side_effect=urllib.error.URLError("offline")) as urlopen:
            with self.assertRaises(CHECKER.ReleaseError):
                CHECKER.registry_crate("example", sleep=waits.append)
        self.assertEqual(urlopen.call_count, CHECKER.LOOKUP_ATTEMPTS)
        self.assertEqual(waits, [CHECKER.LOOKUP_RETRY_SECONDS] * (CHECKER.LOOKUP_ATTEMPTS - 1))

    def test_timeout_then_success_returns_versions(self):
        response = mock.MagicMock()
        response.__enter__.return_value = io.StringIO(json.dumps({"versions": [{"num": "1.0.0"}]}))
        waits = []
        with mock.patch.object(CHECKER.urllib.request, "urlopen",
                               side_effect=[TimeoutError("The read operation timed out"), response]):
            self.assertEqual(CHECKER.registry_crate("example", sleep=waits.append), [{"num": "1.0.0"}])
        self.assertEqual(waits, [CHECKER.LOOKUP_RETRY_SECONDS])

    def test_registry_history_and_invalid_responses(self):
        for document in [{"versions": [{"num": "1.0.0"}]}, {"versions": []}, {}, [],
                         {"versions": [{"missing": "version"}]}]:
            response = mock.MagicMock()
            response.__enter__.return_value = io.StringIO(json.dumps(document))
            with mock.patch.object(CHECKER.urllib.request, "urlopen", return_value=response):
                if isinstance(document, dict) and document.get("versions") == [{"num": "1.0.0"}]:
                    self.assertEqual(CHECKER.registry_crate("example"), document["versions"])
                else:
                    with self.assertRaises(CHECKER.ReleaseError):
                        CHECKER.registry_crate("example")


@unittest.skipUnless(shutil.which("cargo-semver-checks"), "install cargo-semver-checks for real API probes")
class ToolContractTests(unittest.TestCase):
    def test_patch_break_fails_and_major_break_passes(self):
        with tempfile.TemporaryDirectory(prefix="bald-semver-") as temporary:
            root = Path(temporary)
            baseline, current = root / "baseline", root / "current"
            for directory in [baseline, current]:
                (directory / "src").mkdir(parents=True)

            def write(directory, version, source):
                (directory / "Cargo.toml").write_text(
                    f'[package]\nname = "bald-semver-probe"\nversion = "{version}"\nedition = "2024"\n')
                (directory / "src/lib.rs").write_text(source)

            write(baseline, "1.0.0", "pub fn existing() {}\n")
            for version, source, success in [
                ("1.0.1", "pub fn existing() { let _ = 1; }\n", True),
                ("1.0.1", "pub fn replacement() {}\n", False),
                ("2.0.0", "pub fn replacement() {}\n", True),
            ]:
                write(current, version, source)
                result = subprocess.run(
                    ["cargo", "semver-checks", "--manifest-path", str(current / "Cargo.toml"),
                     "--baseline-root", str(baseline), "--package", "bald-semver-probe",
                     "--default-features"], cwd=current, capture_output=True, text=True,
                    env=os.environ | {"RUSTUP_TOOLCHAIN": tomllib.loads(
                        (CHECKER.ROOT / "rust-toolchain.toml").read_text()
                    )["toolchain"]["channel"]},
                )
                output = result.stdout + result.stderr
                self.assertEqual(result.returncode == 0, success, output)
                if not success:
                    self.assertIn("function_missing", output)


if __name__ == "__main__":
    unittest.main()
