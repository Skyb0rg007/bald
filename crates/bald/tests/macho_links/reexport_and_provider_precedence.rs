//! Which provider a dylib's imports and re-exports name: wildcard export
//! lists, private re-exported weak copies, dylib-only inputs and TAPI
//! entry targets, fresh and retained, as in ld64.lld.

use crate::dylib_link_fixture::{ARCHES, DylibLinks};
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::{exports_text, have_tools, nm_with};

fn exports(arch: &str, symbols: &str) -> String {
    format!("exports:\n  - targets: [ {arch}-macos ]\n    symbols: [ {symbols} ]\n")
}

#[test]
fn wildcard_reexports_include_unreferenced_dependency_exports() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let obj = t.main(arch);
        let provider = t.cc(arch, ".data\n.globl _foo, _bar\n_foo:.quad 1\n_bar:.quad 2\n");
        let binary = t.link(arch, &[&provider], &["-install_name", "/provider"], true, false);
        let stub = t.stub(arch, "provider", &exports(arch, "_foo, _bar"));
        let common = t.cc(arch, ".comm _foo,8,3\n");
        for dependency in [&binary, &stub] {
            for reference in [true, false] {
                let what = (arch, dependency, reference);
                let path = t.link(
                    arch,
                    &[&obj, dependency],
                    &["-exported_symbol", "_f*", "-dead_strip_dylibs"],
                    reference,
                    false,
                );
                let listed = exports_text(&path);
                assert!(listed.contains("[re-export] _foo"), "{what:?}: {listed}");
                assert!(!listed.contains("_bar"), "{what:?}: {listed}");
                let path = t.link(arch, &[&obj, &common, dependency], &["-exported_symbol", "_f*"], reference, false);
                assert!(!exports_text(&path).contains("[re-export] _foo"), "{what:?}");
                assert!(Image::read(&path).has("_foo"), "{what:?}");
            }
        }
    }
}

#[test]
fn own_strong_export_beats_private_reexported_weak_copy() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let pointer = |target: &str| {
            t.cc_named(arch, &format!("{arch}-ptr"), &format!(".data\n.globl _ptr\n_ptr:.quad {target}\n"))
        };
        let ptr = pointer("_foo");
        let parent = t.stub(
            arch,
            "A",
            &format!(
                "reexported-libraries:\n  - targets: [ {arch}-macos ]\n    libraries: [ /private/B ]\n{}",
                exports(arch, "_foo")
            ),
        );
        let text = std::fs::read_to_string(&parent).unwrap().replace("...\n", "");
        let private = format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: [ {arch}-macos ]\ninstall-name: /private/B\nexports:\n  - targets: \
             [ {arch}-macos ]\n    weak-symbols: [ _foo ]\n...\n"
        );
        std::fs::write(&parent, text + &private).unwrap();
        let later = t.stub(arch, "C", &exports(arch, "_foo"));
        let inputs = [ptr.as_path(), &parent, &later];
        for reference in [true, false] {
            let path = t.link(arch, &inputs, &[], reference, false);
            assert!(nm_with(&["-m"], &path).contains("_foo (from /A)"), "{arch} reference={reference}");
        }
        // Add a new import through the same cached invocation. Provider
        // discovery during a patch must agree with full-link precedence.
        pointer("0");
        t.link(arch, &inputs, &[], false, true);
        pointer("_foo");
        let path = t.link(arch, &inputs, &[], false, true);
        assert!(nm_with(&["-m"], &path).contains("_foo (from /A)"), "{arch}");
    }
}

#[test]
fn explicit_macho_target_allows_dylib_only_inputs() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let provider = t.cc(arch, ".data\n.globl _foo\n_foo:.quad 1\n");
        let binary = t.link(arch, &[&provider], &["-install_name", "/provider"], true, false);
        let stub = t.stub(arch, "provider", &exports(arch, "_foo"));
        for dependency in [&binary, &stub] {
            for reference in [true, false] {
                let path = t.link(arch, &[dependency], &["-u", "_foo"], reference, false);
                assert!(nm_with(&["-m"], &path).contains("_foo (from /provider)"), "{arch} {dependency:?} {reference}");
            }
            t.link(arch, &[dependency], &["-u", "_foo"], false, true);
            let cached = t.link(arch, &[dependency], &["-u", "_foo"], false, true);
            assert!(nm_with(&["-m"], &cached).contains("_foo (from /provider)"), "{arch} {dependency:?}");
        }
    }
}

#[test]
fn tbd_entry_targets_apply_regardless_of_key_order() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for (arch, other) in [("arm64", "x86_64"), ("x86_64", "arm64")] {
        let ptr = t.cc(arch, ".data\n.globl _ptr\n_ptr:.quad _foo\n");
        let entry = |target: &str| format!("exports:\n  - symbols: [ _foo ]\n    targets: [ {target}-macos ]\n");
        let stub = t.stub_for(&format!("{arch}-macos, {other}-macos"), "order", &entry(other));
        for reference in [true, false] {
            t.link_expecting(arch, &[&ptr, &stub], &[], reference, false, false);
        }
        t.stub_for(&format!("{arch}-macos, {other}-macos"), "order", &entry(arch));
        t.link(arch, &[&ptr, &stub], &[], false, false);
    }
}

/// LLD 23 checks document compatibility but collapses per-symbol platforms
/// for a CPU shared by multiple targets, so bald alone checks the TAPI
/// target semantics then.
#[test]
fn tbd_platform_filters_same_cpu_exports() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    for arch in ARCHES {
        let pointer = |target: &str| {
            t.cc_named(arch, &format!("{arch}-ptr"), &format!(".data\n.globl _ptr\n_ptr:.quad {target}\n"))
        };
        let ptr = pointer("_foo");
        let ios = format!("exports:\n  - targets: [ {arch}-ios ]\n    symbols: [ _foo ]\n");
        let stub = t.stub_for(&format!("{arch}-ios"), "platform", &ios);
        for reference in [true, false] {
            t.link_expecting(arch, &[&ptr, &stub], &[], reference, false, false);
        }
        t.stub_for(&format!("{arch}-macos, {arch}-ios"), "platform", &ios);
        t.link_expecting(arch, &[&ptr, &stub], &[], false, false, false);
        let json = format!(
            "{{\"tapi_tbd_version\": 5, \"main_library\": {{\"target_info\": [{{\"target\": \"{arch}-macos\"}}, \
             {{\"target\": \"{arch}-ios\"}}], \"install_names\": [{{\"name\": \"/platform\"}}], \"exported_symbols\": \
             [{{\"targets\": [\"{arch}-ios\"], \"data\": {{\"global\": [\"_foo\"]}}}}]}}}}"
        );
        std::fs::write(&stub, json).unwrap();
        t.link_expecting(arch, &[&ptr, &stub], &[], false, false, false);
        pointer("0");
        t.link(arch, &[&ptr, &stub], &[], false, true);
        pointer("_foo");
        t.link_expecting(arch, &[&ptr, &stub], &[], false, true, false);
    }
}
