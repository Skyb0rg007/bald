#![cfg(target_os = "linux")]
//! Mach-O audit regressions (round 11): realistic compiler output linked with
//! bald as ld64.lld, checked against the pinned ld64.lld 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::le32;
use bald_test_support_macho::macho::{Md, assert_success, have_clangxx};

const MH_WEAK_DEFINES: u32 = 0x8000;
const MH_BINDS_TO_WEAK: u32 = 0x1_0000;

/// A stand-in SDK whose libc++ stub defines `operator new`/`operator delete`
/// weakly, as the macOS SDK's `libc++.tbd` lists them under `weak-symbols`.
fn cxx_sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\n\
             install-name: '/usr/lib/libSystem.B.dylib'\ncurrent-version: 1319\n\
             exports:\n  - targets: {targets}\n    symbols: [ _malloc, _free, _puts, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    std::fs::write(
        lib.join("libc++.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\n\
             install-name: '/usr/lib/libc++.1.dylib'\ncurrent-version: 1500\n\
             exports:\n  - targets: {targets}\n    symbols: [ __ZNSt3__14coutE ]\n    \
             weak-symbols: [ __ZdlPv, __Znwm ]\n...\n"
        ),
    )
    .unwrap();
    root
}

fn run_linker(program: &Path, bald: bool, args: &[&str], out: &Path, inputs: &[&Path]) -> Output {
    let mut command = Command::new(program);
    if bald {
        command.env("BALD_CACHE", "0");
    }
    command.args(args).arg("-o").arg(out).args(inputs).output().unwrap()
}

fn header_flags(path: &Path) -> u32 {
    le32(&std::fs::read(path).unwrap(), 24)
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// An image that replaces a dylib's weak definition with a strong one (the
/// usual `operator new`/`operator delete` replacement of allocators such as
/// jemalloc, mimalloc or tcmalloc, overriding libc++'s weak definitions) sets
/// `MH_WEAK_DEFINES`, so dyld's weak coalescing finds it, but not
/// `MH_BINDS_TO_WEAK`, which says the image *binds to* weak definitions: ld64
/// sets the former for `overridesWeakExternalSymbols` and the latter only for
/// `usesWeakExternalSymbols` or weak exports, and ld64.lld 23 sets it only
/// for weak exports or weak-binding entries. bald sets both, on arm64 and
/// x86_64, for executables, dylibs and bundles and with both fixup formats:
/// `bald-macho-finish-emit` computes `binds_to_weak || weak_defines`, and
/// `weak_defines` already counts strong overrides (`bald-macho-exports`), so
/// the repair that made a weak *export* set both flags also sets
/// `MH_BINDS_TO_WEAK` for a strong override. `otool -hv` and dyld see an
/// image that claims to bind to weak symbols it never binds to.
#[test]
fn strong_override_of_dylib_weak_definition_sets_only_weak_defines() {
    if !have_clangxx() {
        eprintln!("skipping: needs clang++");
        return;
    }
    let t = Md::new();
    let sdk = cxx_sdk(&t);
    let sdk = sdk.to_str().unwrap();
    let source = "typedef __SIZE_TYPE__ size_t;\n\
                  extern \"C\" void *malloc(size_t); extern \"C\" void free(void *);\n\
                  void *operator new(size_t n) { return malloc(n); }\n\
                  void operator delete(void *p) noexcept { free(p); }\n\
                  int main() { int *p = new int(3); int r = *p; delete p; return r; }\n";
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos13");
        let object = t.compile(&["clang++", "-target", &target], &format!("new_{arch}.cpp"), source, &["-O1"]);
        for (kind, extra) in [("exe", &[][..]), ("dylib", &["-dylib"][..]), ("bundle", &["-bundle"][..])] {
            for chained in [true, false] {
                let mut args = vec!["-arch", arch, "-platform_version", "macos", "13.0", "13.0", "-syslibroot", sdk];
                args.extend(["-lSystem", "-lc++"]);
                args.extend(extra);
                if !chained {
                    args.push("-no_fixup_chains");
                }
                let tag = format!("{arch}-{kind}-{}", if chained { "chained" } else { "opcodes" });
                let reference = t.path(&format!("ref-{tag}"));
                let ours = t.path(&format!("bald-{tag}"));
                let output = run_linker(&reference_lld_path(Flavor::Ld64Lld), false, &args, &reference, &[&object]);
                assert_success(&output, "reference ld64.lld");
                let output = run_linker(&bald_executable(), true, &args, &ours, &[&object]);
                assert_success(&output, "bald");
                let mask = MH_WEAK_DEFINES | MH_BINDS_TO_WEAK;
                let (expected, actual) = (header_flags(&reference) & mask, header_flags(&ours) & mask);
                assert_eq!(expected, MH_WEAK_DEFINES, "{tag}: reference flags");
                if actual != expected {
                    failures.push(format!("{tag}: bald {actual:#x}, ld64.lld {expected:#x}"));
                }
            }
        }
    }
    assert!(
        failures.is_empty(),
        "a strong override of a dylib's weak definition must set MH_WEAK_DEFINES only:\n{}",
        failures.join("\n")
    );
}

/// Severity: runtime. Input: compiler-generated.
///
/// `-ObjC` loads every archive member that holds Objective-C classes or
/// categories, or Swift code: any `__TEXT,__swift*` section (type and
/// conformance records the Swift runtime finds by section, with no symbol
/// anyone references). ld64.lld 23 applies the rule to LLVM bitcode members
/// too (LLVM's `isBitcodeContainingObjCCategory` matches `__TEXT,__swift`),
/// so Swift built with LTO (`-lto=llvm-full`, as SwiftPM/Xcode release
/// builds of static libraries do) keeps its metadata. bald applies the Swift
/// half of the rule to native members only: for bitcode it asks the loaded
/// libLTO's `lto_module_has_objc_category` (LLVM 18's checks only
/// `__objc_catlist`/`__category`) and its own bitstream fallback
/// (`bald-llvm-irsymtab` `Probe::ObjcCategory`) also omits `__TEXT,__swift`,
/// so the member is never loaded and its `__swift5_*` records vanish: the
/// Swift runtime then cannot find those types or protocol conformances
/// (`as?` casts fail, reflection lookups return nil). The reproducer stands
/// in for Swift bitcode with a C global placed in `__TEXT,__swift5_types`.
/// Likely `crates/bald-macho-driver-lto` (bitcode `-ObjC` selection).
#[test]
fn objc_flag_loads_bitcode_archive_members_with_swift_sections() {
    let t = Md::new();
    let Ok(probe) = Command::new("clang")
        .args(["-target", "arm64-apple-macos13", "-flto", "-x", "c", "-c", "-", "-o", "/dev/null"])
        .stdin(std::process::Stdio::null())
        .output()
    else {
        eprintln!("skipping: needs clang");
        return;
    };
    if !probe.status.success() {
        eprintln!("skipping: clang cannot emit arm64 bitcode");
        return;
    }
    let main = t.compile(&["clang", "-target", "arm64-apple-macos13"], "main.c", "int main(void) { return 0; }\n", &[]);
    let swift = t.compile(
        &["clang", "-target", "arm64-apple-macos13"],
        "types.c",
        "__attribute__((section(\"__TEXT,__swift5_types\"), used))\n\
         static const int type_records[2] = {1, 2};\n\
         int swift_module_init(void) { return type_records[0]; }\n",
        &["-O1", "-flto"],
    );
    let archive = t.path("libSwiftModule.a");
    let _ = std::fs::remove_file(&archive);
    let output = Command::new("llvm-ar").arg("rcs").arg(&archive).arg(&swift).output();
    let Ok(output) = output else {
        eprintln!("skipping: needs llvm-ar");
        return;
    };
    assert_success(&output, "llvm-ar");
    let sdk = bald_test_support_macho::macho::Sdk::stand_in();
    let args =
        ["-arch", "arm64", "-platform_version", "macos", "13.0", "13.0", "-syslibroot", &sdk.path, "-lSystem", "-ObjC"];
    let reference = t.path("ref");
    let output = run_linker(&reference_lld_path(Flavor::Ld64Lld), false, &args, &reference, &[&main, &archive]);
    assert_success(&output, "reference ld64.lld");
    let has_swift = |path: &Path| {
        let text = Command::new("llvm-objdump").args(["--macho", "--section-headers"]).arg(path).output().unwrap();
        String::from_utf8_lossy(&text.stdout).contains("__swift5_types")
    };
    assert!(has_swift(&reference), "ld64.lld 23 loads the Swift bitcode member under -ObjC");
    let ours = t.path("bald");
    let output = run_linker(&bald_executable(), true, &args, &ours, &[&main, &archive]);
    assert_success(&output, "bald");
    assert!(
        has_swift(&ours),
        "-ObjC must load a bitcode archive member with a __TEXT,__swift5_types section, as ld64.lld 23 does"
    );
}
