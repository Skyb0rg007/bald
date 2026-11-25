#![cfg(target_os = "linux")]

use crate::macho_edits::Sdk;
use crate::support::{header_flags, libp_weak};
use bald_test_support_macho::macho::{assert_success, llvm_tool};
use std::path::Path;

const SDK: Sdk =
    Sdk { system_symbols: "_puts, _printf, __tlv_bootstrap, dyld_stub_binder", stats: &["patch-place", "declined"] };

const MH_BINDS_TO_WEAK: u32 = 0x1_0000;

/// A reference to a dylib's weak definition is a binding dyld must coalesce, so
/// ld64.lld 23 and bald's full link set `MH_BINDS_TO_WEAK`. Classic (opcode)
/// images keep it.
#[test]
fn macho_chained_patch_keeps_binds_to_weak_for_a_dylib_weak_definition() {
    const CALLER: &str = "int pw(void);\nint m(void) { return pw(); }\n";
    for arch in ["arm64", "x86_64"] {
        let Some((_t, out)) = SDK.edit(
            arch,
            "13.0",
            (CALLER, &[]),
            "int g(int x) { return x + 1; }\n",
            "int g(int x) { return x + 2; }\n",
            &["-bundle"],
        ) else {
            return;
        };
        let fresh = header_flags(&out.fresh);
        assert_ne!(fresh & MH_BINDS_TO_WEAK, 0, "{arch}: a full link binds to libp's weak _pw");
        if let Some(reference) = &out.reference {
            assert_eq!(header_flags(reference) & MH_BINDS_TO_WEAK, MH_BINDS_TO_WEAK, "{arch}: ld64.lld 23 agrees");
        }
        assert_eq!(
            header_flags(&out.cached) & MH_BINDS_TO_WEAK,
            MH_BINDS_TO_WEAK,
            "{arch}: patched header flags {:#x}, fresh {fresh:#x}: {}",
            header_flags(&out.cached),
            out.stats
        );
    }
}

#[test]
fn macho_patch_keeps_library_strength_only_lto_dropped_code_declares() {
    const LTO_WEAK: &str = "extern int p1(void) __attribute__((weak_import));\n\
                            int unused(void) { return p1 ? p1() : 0; }\n";
    const LTO_STRONG: &str = "int p1(void);\nint unused(void) { return p1(); }\n";
    let plain = |n: u32| format!("int main(void) {{ return {n}; }}\n");
    let weak_user = |n: u32| {
        format!(
            "extern int p1(void) __attribute__((weak_import));\n\
             int main(void) {{ return {n} + (p1 ? 1 : 0); }}\n"
        )
    };
    let cases = [
        ("lto-only weak reference", LTO_WEAK, plain(1), plain(2), true),
        ("lto-only strong reference", LTO_STRONG, weak_user(1), weak_user(2), false),
    ];
    for (label, bitcode, first, second, weak) in &cases {
        for arch in ["arm64", "x86_64"] {
            let Some((_t, out)) = SDK.edit(arch, "13.0", (bitcode, &["-flto"]), first, second, &[]) else {
                return;
            };
            assert_eq!(libp_weak(&out.fresh), *weak, "{label}, {arch}: bald's full link");
            if let Some(reference) = &out.reference {
                assert_eq!(libp_weak(reference), *weak, "{label}, {arch}: ld64.lld 23");
            }
            assert_eq!(libp_weak(&out.cached), *weak, "{label}, {arch}: the patched libp load: {}", out.stats);
        }
    }
}

/// The image's `__text` disassembly with symbolic comments.
fn disassembly(image: &Path) -> String {
    let output = llvm_tool("llvm-objdump").args(["--macho", "-d", "--no-show-raw-insn"]).arg(image).output().unwrap();
    assert_success(&output, "llvm-objdump");
    String::from_utf8_lossy(&output.stdout).into_owned()
}

/// When the bitcode's weak copy prevailed in the earlier link, LTO inlined it
/// into `f0`; the native object's edit is patched in place (`patch-place`) and
/// keeps that generated code, so the patched `f0` still prints "weak wf" while
/// every other caller reaches the strong one. Fails on arm64 and x86-64.
#[test]
fn macho_patch_declines_a_strong_definition_overriding_a_bitcode_weak_copy() {
    const BITCODE: &str = "int puts(const char *);\n\
                           __attribute__((weak)) int wf(void) { puts(\"weak wf\"); return 0; }\n\
                           int f0(void) { return wf(); }\n\
                           int g(void);\n\
                           int main(void) { return f0() + g(); }\n";
    const BEFORE: &str = "int g(void) { return 1; }\n";
    const AFTER: &str = "int puts(const char *);\n\
                         int wf(void) { puts(\"strong wf\"); return 1; }\n\
                         int g(void) { return 2; }\n";
    for arch in ["arm64", "x86_64"] {
        let Some((_t, out)) = SDK.edit(arch, "13.0", (BITCODE, &["-flto"]), BEFORE, AFTER, &[]) else {
            return;
        };
        let weak_body = "literal pool for: \"weak wf\"";
        assert!(!disassembly(&out.fresh).contains(weak_body), "{arch}: a full link drops the weak copy");
        if let Some(reference) = &out.reference {
            assert!(!disassembly(reference).contains(weak_body), "{arch}: ld64.lld 23 drops the weak copy");
        }
        let patched = disassembly(&out.cached);
        assert!(
            !patched.contains(weak_body),
            "{arch}: the patched image still runs the overridden weak wf ({}):\n{patched}",
            out.stats
        );
    }
}
