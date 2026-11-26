//! A missing `-alias` target follows ld64.lld's policy: a warning naming
//! it, not an error.

use crate::support::macho_tools;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_lld::{Flavor, reference_lld_path};

#[test]
fn missing_alias_target_is_a_warning() {
    if !macho_tools() {
        return;
    }
    let t = AsmLinks::new();
    let object = t.obj_for("mac", "x86_64-apple-macos", &[], ".text\n.globl _test\n_test: ret\n");
    let args = [
        "-arch",
        "x86_64",
        "-platform_version",
        "macos",
        "11.0",
        "11.0",
        "-dylib",
        &object,
        "-alias",
        "_missing",
        "_alias",
    ];
    for (linker, names) in [(reference_lld_path(Flavor::Ld64Lld), false), (t.bald("bald"), true)] {
        let output = t.link(&linker, &args);
        let stderr = String::from_utf8_lossy(&output.stderr);
        assert!(output.status.success(), "{linker:?}: {stderr}");
        assert!(stderr.to_lowercase().contains("warning"), "{linker:?}: {stderr}");
        assert!(!names || stderr.contains("_missing"), "{linker:?}: {stderr}");
    }
}
