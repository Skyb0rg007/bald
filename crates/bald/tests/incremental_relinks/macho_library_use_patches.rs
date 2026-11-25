#![cfg(target_os = "linux")]

use crate::macho_edits::Sdk;
use crate::support::{header_flags, libp_weak};
use bald_test_support_macho::macho::{assert_success, llvm_tool};
use std::path::Path;

const SDK: Sdk =
    Sdk { system_symbols: "_puts, _printf, dyld_stub_binder", stats: &["patch-place", "declined", "replan"] };

/// The edited object's last strong libp reference becomes `weak_import`. Fails
/// for a weak (coalesced with libp's weak `_pw`) and a strong local definition,
/// with opcode and chained fixups, arm64 and x86-64.
#[test]
fn macho_patch_does_not_count_a_locally_defined_dylib_export_as_a_strong_library_use() {
    const FIRST: &str = "int p1(void); int pw(void);\nint g(void) { return p1() + pw(); }\n";
    const SECOND: &str = "extern int p1(void) __attribute__((weak_import)); int pw(void);\n\
                          int g(void) { return (p1 ? p1() : 0) + pw(); }\n";
    for definition in ["__attribute__((weak)) int pw(void) { return 70; }\n", "int pw(void) { return 70; }\n"] {
        for (arch, version) in [("arm64", "13.0"), ("arm64", "11.0"), ("x86_64", "11.0")] {
            let Some((_t, out)) = SDK.edit(arch, version, (definition, &[]), FIRST, SECOND, &["-bundle"]) else {
                return;
            };
            let label = format!("{arch} {version}, {}", definition.trim());
            assert!(libp_weak(&out.fresh), "{label}: bald's full link weak-links libp");
            if let Some(reference) = &out.reference {
                assert!(libp_weak(reference), "{label}: ld64.lld 23 weak-links libp");
            }
            assert!(libp_weak(&out.cached), "{label}: the patched image loads libp strongly ({})", out.stats);
        }
    }
}

/// Whether the image's export trie holds `name`.
fn exports(image: &Path, name: &str) -> bool {
    let output = llvm_tool("llvm-objdump").args(["--macho", "--exports-trie"]).arg(image).output().unwrap();
    assert_success(&output, "llvm-objdump");
    String::from_utf8_lossy(&output.stdout).lines().any(|line| line.split_whitespace().nth(1) == Some(name))
}

/// The patch (`patch-place`) keeps the LTO output generated while the native
/// reference existed, so the patched executable still exports `_h` (visible to
/// `dlsym` and `-bundle_loader` bundles). arm64 and x86-64, with and without
/// `-dead_strip`.
#[test]
fn macho_patch_reinternalizes_a_bitcode_definition_whose_last_native_reference_goes() {
    const BITCODE: &str = "int puts(const char *);\n\
                           int h(void) { puts(\"h\"); return 3; }\n\
                           int g(void);\n\
                           int main(void) { return g(); }\n";
    const FIRST: &str = "int h(void);\nint g(void) { return h(); }\n";
    const SECOND: &str = "int g(void) { return 2; }\n";
    for (arch, flags) in [("arm64", &[][..]), ("x86_64", &["-dead_strip"][..])] {
        let Some((_t, out)) = SDK.edit(arch, "13.0", (BITCODE, &["-flto"]), FIRST, SECOND, flags) else {
            return;
        };
        assert!(!exports(&out.fresh, "_h"), "{arch}: bald's full link internalizes h");
        if let Some(reference) = &out.reference {
            assert!(!exports(reference, "_h"), "{arch}: ld64.lld 23 internalizes h");
        }
        assert!(!exports(&out.cached, "_h"), "{arch}: the patched executable still exports _h ({})", out.stats);
    }
}

const MH_WEAK_DEFINES: u32 = 0x8000;

/// The same happens when the edit itself adds the override. Opcode-fixup images
/// decline ("changed exports need a fresh classic weak-bind stream"). arm64 and
/// x86-64.
#[test]
fn macho_chained_patch_keeps_weak_defines_for_a_strong_override_of_a_dylib_weak_definition() {
    const OVERRIDE: &str = "int pw(void) { return 7; }\nint fb(void) { return pw(); }\n";
    const FIRST: &str = "int g(void) { return 1; }\n";
    const SECOND: &str = "int g(void) { return 2; }\nint added(void) { return 5; }\n";
    for arch in ["arm64", "x86_64"] {
        let Some((_t, out)) = SDK.edit(arch, "13.0", (OVERRIDE, &[]), FIRST, SECOND, &["-bundle"]) else {
            return;
        };
        let fresh = header_flags(&out.fresh);
        assert_ne!(fresh & MH_WEAK_DEFINES, 0, "{arch}: a full link overrides libp's weak _pw");
        if let Some(reference) = &out.reference {
            assert_ne!(header_flags(reference) & MH_WEAK_DEFINES, 0, "{arch}: ld64.lld 23 agrees");
        }
        assert_ne!(
            header_flags(&out.cached) & MH_WEAK_DEFINES,
            0,
            "{arch}: patched header flags {:#x}, fresh {fresh:#x}: {}",
            header_flags(&out.cached),
            out.stats
        );
    }
}
