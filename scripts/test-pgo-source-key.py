#!/usr/bin/env -S uv run --managed-python --python 3.13 --script

import tempfile
import unittest
from pathlib import Path

from script_support import load_script


MODULE = load_script("pgo-source-key.py")


class SourceKeyTests(unittest.TestCase):
    def setUp(self) -> None:
        self.temporary = tempfile.TemporaryDirectory()
        self.root = Path(self.temporary.name)
        self.write("Cargo.toml", "[workspace]\nmembers = ['crates/example']\n")
        self.write("Cargo.lock", "version = 4\n")
        self.write("rust-toolchain.toml", "[toolchain]\nchannel = 'stable'\n")
        self.write("crates/example/Cargo.toml", "[package]\nname = 'example'\n")
        self.write("crates/example/src/lib.rs", "pub fn value() -> u8 { 1 }\n")
        self.write("crates/example/tests/integration.rs", "ignored by release builds\n")
        self.write("third-party/rayon-core/Cargo.toml", "[package]\nname = 'rayon-core'\n")
        self.write("third-party/rayon-core/src/lib.rs", "pub fn rayon() {}\n")
        self.write("third-party/rayon/Cargo.toml", "[package]\nname = 'bald-rayon'\n")
        self.write("third-party/rayon/src/lib.rs", "pub fn rayon() {}\n")

    def tearDown(self) -> None:
        self.temporary.cleanup()

    def write(self, relative: str, contents: str) -> None:
        path = self.root / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(contents)

    def key(self, rustc: bytes = b"rustc one") -> str:
        return MODULE.source_key(self.root, rustc, b"cargo one")

    def test_production_source_and_toolchain_change_the_key(self) -> None:
        original = self.key()
        self.write("crates/example/src/lib.rs", "pub fn value() -> u8 { 2 }\n")
        self.assertNotEqual(original, self.key())
        self.assertNotEqual(self.key(), self.key(b"rustc two"))

    def test_manifests_and_patched_dependencies_change_the_key(self) -> None:
        original = self.key()
        self.write("Cargo.toml", "[workspace]\nmembers = []\n")
        self.assertNotEqual(original, self.key())
        self.write("Cargo.toml", "[workspace]\nmembers = ['crates/example']\n")
        self.write("third-party/rayon-core/src/lib.rs", "pub fn changed() {}\n")
        self.assertNotEqual(original, self.key())

    def test_profile_storage_helper_changes_the_key(self) -> None:
        original = self.key()
        self.write("scripts/pgo-storage.py", "# revised profile materialization\n")
        self.assertNotEqual(original, self.key())

    def test_vendored_rayon_wrapper_changes_the_key(self) -> None:
        original = self.key()
        self.write("third-party/rayon/src/lib.rs", "pub fn changed() {}\n")
        self.assertNotEqual(original, self.key())

    def test_non_release_files_do_not_change_the_key(self) -> None:
        original = self.key()
        self.write("README.md", "new documentation\n")
        self.write("crates/example/tests/integration.rs", "new test\n")
        self.assertEqual(original, self.key())

    def test_toolchain_key_excludes_source_but_includes_tools(self) -> None:
        original = MODULE.toolchain_key(b"rustc one", b"cargo one")
        self.write("crates/example/src/lib.rs", "pub fn changed() {}\n")
        self.assertEqual(original, MODULE.toolchain_key(b"rustc one", b"cargo one"))
        self.assertNotEqual(original, MODULE.toolchain_key(b"rustc two", b"cargo one"))
        self.assertNotEqual(original, MODULE.toolchain_key(b"rustc one", b"cargo two"))


if __name__ == "__main__":
    unittest.main()
