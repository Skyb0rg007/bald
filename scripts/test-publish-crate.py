#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Exercise publication boundaries; also run real API-break probes when installed."""

import argparse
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


class RegistryTests(unittest.TestCase):
    def test_only_not_found_counts_as_first_publication(self):
        for code in [404, 403, 429, 500]:
            error = urllib.error.HTTPError("https://crates.io/", code, "failure", {}, None)
            with mock.patch.object(CHECKER.urllib.request, "urlopen", side_effect=error):
                if code == 404:
                    self.assertIsNone(CHECKER.registry_crate("example"))
                else:
                    with self.assertRaises(CHECKER.ReleaseError):
                        CHECKER.registry_crate("example")

    def test_network_failure_stops_release(self):
        with mock.patch.object(CHECKER.urllib.request, "urlopen",
                               side_effect=urllib.error.URLError("offline")):
            with self.assertRaises(CHECKER.ReleaseError):
                CHECKER.registry_crate("example")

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
