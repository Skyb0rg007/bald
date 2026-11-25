#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check the environment-access guard's test exemptions, literal handling and crate scope."""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest

from script_support import load_script


class EnvReadTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = load_script("check-env-reads.py", "check_env_reads_under_test")

    def run_tree(self, files: dict[str, str]) -> tuple[int, str]:
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for name, text in files.items():
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(text)
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                status = self.checker.main(root)
            return status, output.getvalue()

    def test_production_reads_are_rejected(self):
        for source in [
            'fn f() { std::env::var_os("PATH"); }',
            'use std::env;\nfn f() { env::var("X").ok(); }',
            "fn f() { unsafe { std::env::remove_var(NAME) } }",
            "fn f() { unsafe { libc::getenv(name) }; }",
        ]:
            with self.subTest(source=source):
                status, output = self.run_tree({"crates/a/Cargo.toml": "", "crates/a/src/lib.rs": source})
                self.assertEqual(status, 1)
                self.assertIn("crates/a/src/lib.rs:", output)

    def test_tests_comments_literals_and_exempt_crates_are_allowed(self):
        status, output = self.run_tree({
            "crates/a/Cargo.toml": "",
            "crates/a/src/lib.rs": (
                '// std::env::var_os("PATH")\n'
                'const NOTE: &str = "std::env::var_os";\n'
                "fn current() -> std::path::PathBuf { std::env::current_dir().unwrap() }\n"
                '#[cfg(test)]\nmod tests {\n    fn f() { std::env::var_os("X"); }\n}\n'
                '#[cfg(all(test, unix))]\nfn g() { std::env::var_os("X"); }\n'
                "#[cfg(test)]\nmod outside;\n"
            ),
            "crates/a/src/outside.rs": 'fn f() { std::env::var_os("X"); }',
            "crates/a/src/outside/deeper.rs": 'fn f() { std::env::var_os("X"); }',
            "crates/a/tests/t.rs": 'fn f() { std::env::var_os("X"); }',
            "crates/a/build.rs": 'fn main() { std::env::var("OUT_DIR"); }',
            "crates/bald-env/Cargo.toml": "",
            "crates/bald-env/src/lib.rs": 'fn f() { std::env::var_os("X"); }',
            "crates/bald-test-support-x/Cargo.toml": "",
            "crates/bald-test-support-x/src/lib.rs": 'fn f() { std::env::var_os("X"); }',
        })
        self.assertEqual(status, 0, output)

    def test_code_after_a_test_module_is_checked(self):
        source = '#[cfg(test)]\nmod tests {\n    fn f() {}\n}\n\nfn g() { std::env::var_os("X"); }\n'
        status, output = self.run_tree({"crates/a/Cargo.toml": "", "crates/a/src/lib.rs": source})
        self.assertEqual(status, 1)
        self.assertIn("crates/a/src/lib.rs:6:", output)


if __name__ == "__main__":
    unittest.main()
