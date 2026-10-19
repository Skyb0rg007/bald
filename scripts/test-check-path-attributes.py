#!/usr/bin/env -S uv run --managed-python --python 3.13 --script
"""Check the attribute ban's conditional cases, literal handling and source scope."""

import contextlib
import io
from pathlib import Path
import tempfile
import unittest

from script_support import load_script


class PathAttributeTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.checker = load_script("check-path-attributes.py", "check_path_attributes_under_test")

    def test_direct_and_multiline_attributes(self):
        for source in [
            '#[path = "other.rs"] mod other;',
            '# ! [path = "other.rs"]',
            '# /* nested /* comment */ */ [\npath\n= "other.rs"] mod other;',
            '#[r#path = r"other.rs"] mod other;',
        ]:
            with self.subTest(source=source):
                self.assertEqual(len(self.checker.path_attribute_lines(source)), 1)

    def test_conditional_attributes_are_rejected_even_when_disabled(self):
        for source in [
            '#[cfg_attr(any(), path = "other.rs")] mod other;',
            '#[cfg_attr(all(), allow(dead_code), path = "other.rs")] mod other;',
            '#[cfg_attr(any(), cfg_attr(all(unix, not(test)), path = "other.rs"))]',
            '#[cfg_attr(\nany(),\npath = "other.rs",\n)] mod other;',
        ]:
            with self.subTest(source=source):
                self.assertEqual(len(self.checker.path_attribute_lines(source)), 1)

    def test_comments_and_literals_are_allowed(self):
        source = r'''// #[path = "comment.rs"]
/* #[path = "outer.rs"] /* #[path = "inner.rs"] */ */
/// Documentation: #[path = "example.rs"]
#[doc = "#[path = \"example.rs\"]"]
const TEXT: &str = "escaped quote: \" #[path = \"example.rs\"]";
const RAW: &str = r###"#[path = "example.rs"]"###;
const BYTES: &[u8] = br##"#[path = "example.rs"]"##;
const C: &std::ffi::CStr = cr#"#[path = "example.rs"]"#;
const HASH: char = '#';
const QUOTE: char = '\'';
fn borrow<'a>(value: &'a str) -> &'a str { value }
'''
        self.assertEqual(self.checker.path_attribute_lines(source), [])

    def test_cfg_predicates_and_unrelated_attributes_are_allowed(self):
        source = '''#[cfg(path = "custom-cfg-value")]
#[cfg_attr(path = "custom-cfg-value", allow(dead_code))]
#[some_tool::path = "value"]
fn ordinary() { let path = "file.rs"; }
'''
        self.assertEqual(self.checker.path_attribute_lines(source), [])

    def test_reports_each_attribute_on_its_own_line(self):
        source = '\n#[path = "a.rs"] mod a;\n#[cfg_attr(any(),\npath = "b.rs")] mod b;'
        self.assertEqual(self.checker.path_attribute_lines(source), [2, 4])

    def test_attributes_in_macro_bodies_are_rejected(self):
        source = 'macro_rules! module { () => { #[path = "other.rs"] mod other; } }'
        self.assertEqual(self.checker.path_attribute_lines(source), [1])

    def test_scans_tests_benches_and_fuzz_but_excludes_builds_and_vendor(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            paths = [
                "crates/example/src/lib.rs", "crates/example/tests/check.rs",
                "crates/example/benches/check.rs", "fuzz/fuzz_targets/check.rs",
                "fuzz/target/generated.rs", "third-party/vendor/src/lib.rs",
            ]
            for name in paths:
                path = root / name
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text('#[path = "other.rs"] mod other;\n')
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(self.checker.main(root), 1)
            self.assertEqual(output.getvalue().count(":1: forbidden #[path]"), 4)
            self.assertNotIn("generated.rs", output.getvalue())
            self.assertNotIn("vendor", output.getvalue())
            for name in paths[:4]:
                (root / name).write_text('mod other; // #[path = "old.rs"]\n')
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(self.checker.main(root), 0)


if __name__ == "__main__":
    unittest.main()
