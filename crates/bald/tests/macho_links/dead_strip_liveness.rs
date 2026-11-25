#![cfg(target_os = "linux")]
//! Mach-O liveness audit regressions (round 15), found by differential
//! fuzzing of bald as ld64.lld against the pinned ld64.lld 23 (random C,
//! C++ and Objective-C objects linked with `-dead_strip`, `--icf`,
//! `-order_file`, export lists and dependent dylibs; structural oracle on
//! the surviving symbols, every pointer and branch target, unwind entries,
//! exports and load commands).

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::image::dylib_commands;
use bald_test_support_macho::macho::{Md, assert_success, have_tools};

const TARGETS: &str = "[ arm64-macos, x86_64-macos ]";
const LC_LOAD_DYLIB: u32 = 0xc;

/// A stand-in SDK root holding a libSystem stub.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    std::fs::create_dir_all(root.join("usr/lib")).unwrap();
    std::fs::write(
        root.join("usr/lib/libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {TARGETS}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1\nexports:\n  - targets: {TARGETS}\n    symbols: [ _puts, dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    root
}

fn link(program: &Path, arch: &str, root: &Path, out: &Path, args: &[&Path], flags: &[&str]) {
    let output = Command::new(program)
        .env("BALD_CACHE", "0")
        .args(["-arch", arch, "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
        .arg(root)
        .arg("-o")
        .arg(out)
        .args(args)
        .args(flags)
        .arg("-lSystem")
        .output()
        .unwrap();
    assert_success(&output, &program.display().to_string());
}

/// (load command, install name) of every dylib the image loads.
fn loads(image: &Path) -> Vec<(u32, String)> {
    let data = std::fs::read(image).unwrap();
    dylib_commands(&data).into_iter().filter(|c| c.cmd != 0xd).map(|c| (c.cmd, c.name)).collect()
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// ld64.lld 23 (like ld64, whose man page says `-dead_strip_dylibs`
/// "suppresses the generation of load commands for dylibs which supplied no
/// symbols during the link") decides whether a dylib is used from symbol
/// resolution: a dylib that resolved any undefined reference is referenced
/// (`DylibFile::isReferenced`), even when `-dead_strip` later removes the
/// code holding that reference. bald judges dylib use from the imports of
/// the live atoms only. With `main.o` whose only call into `liblog.dylib`
/// (`log_event`) sits in a function nothing calls, `-dead_strip
/// -dead_strip_dylibs` makes bald drop `LC_LOAD_DYLIB
/// /usr/lib/liblog.dylib` (ld64.lld keeps it), so the library is no longer
/// loaded and its initializers (here a constructor; in practice framework
/// `+load` methods, categories, registration constructors) never run. The
/// same rule makes plain `-dead_strip` weak-load a dylib (`LC_LOAD_WEAK_DYLIB`)
/// when the live code's only reference to it is `weak_import` and the dead
/// code's strong one is ignored (ld64.lld: `LC_LOAD_DYLIB`). arm64 and
/// x86_64. Found by the round-15 `-dead_strip` liveness fuzzer (dependent
/// dylib defining a pool symbol referenced only from stripped code). Likely
/// `crates/bald-macho-dylib-plan/src/lib.rs` (`unused` / `weaken_optional`
/// fed the live imports) via `crates/bald-macho-link`.
#[test]
fn dead_strip_dylibs_keeps_a_dylib_referenced_only_from_stripped_code() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let cc = |name: &str, src: &str| t.compile(&["clang", "-target", &target], name, src, &["-O1"]);
        let lib = cc(
            &format!("log_{arch}.c"),
            "int puts(const char *);\n\
             __attribute__((constructor)) static void announce(void) { puts(\"liblog loaded\"); }\n\
             int log_event(int x) { return puts(\"event\") + x; }\n\
             int log_optional(int x) { return x; }\n",
        );
        let dylib = t.path(&format!("liblog_{arch}.dylib"));
        link(&reference, arch, &root, &dylib, &[&lib], &["-dylib", "-install_name", "/usr/lib/liblog.dylib"]);
        let dead_call = cc(
            &format!("main_{arch}.c"),
            "int log_event(int);\n\
             int debug_dump(int x) { return log_event(x); }\n\
             int main(void) { return 0; }\n",
        );
        let weak_live = cc(
            &format!("weak_{arch}.c"),
            "int log_event(int);\n\
             int log_optional(int) __attribute__((weak_import));\n\
             int debug_dump(int x) { return log_event(x); }\n\
             int main(int argc, char **argv) { return log_optional ? log_optional(argc) : 0; }\n",
        );
        for (case, object, flags) in [
            ("dead_strip_dylibs", &dead_call, &["-dead_strip", "-dead_strip_dylibs"][..]),
            ("weak_live_strong_dead", &weak_live, &["-dead_strip"][..]),
        ] {
            let mut images = Vec::new();
            for (who, program) in [("ref", &reference), ("bald", &bald_executable())] {
                let image = t.path(&format!("{who}_{case}_{arch}"));
                link(program, arch, &root, &image, &[object, &dylib], flags);
                images.push(loads(&image));
            }
            let liblog = |l: &Vec<(u32, String)>| l.iter().find(|(_, n)| n == "/usr/lib/liblog.dylib").map(|(c, _)| *c);
            assert_eq!(liblog(&images[0]), Some(LC_LOAD_DYLIB), "{arch} {case}: ld64.lld loads liblog strongly");
            if images[0] != images[1] {
                failures.push(format!("{arch} {case}: ld64.lld {:?}, bald {:?}", images[0], images[1]));
            }
        }
    }
    assert!(
        failures.is_empty(),
        "liblog resolved log_event during the link, so it stays a strong LC_LOAD_DYLIB even though \
         -dead_strip removed debug_dump (ld64.lld 23): {failures:#?}"
    );
}

/// A native common satisfies its references before GC. Once both the
/// referencing function and common die, their name must not make an
/// otherwise unused dylib look referenced just because it exports it too.
#[test]
fn dead_stripped_native_common_does_not_retain_a_dylib_exporting_the_same_name() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = Md::new();
    let root = sdk(&t);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    for arch in ["arm64", "x86_64"] {
        let target = format!("{arch}-apple-macos11");
        let main = t.compile(
            &["clang", "-target", &target],
            &format!("dead_common_main_{arch}.c"),
            "extern int pool;\nint unused(void) { return pool; }\nint main(void) { return 0; }\n",
            &["-O1"],
        );
        let common = t.compile(
            &["clang", "-target", &target],
            &format!("dead_common_native_{arch}.c"),
            "int pool;\n",
            &["-O1", "-fcommon"],
        );
        let provider = t.compile(
            &["clang", "-target", &target],
            &format!("dead_common_provider_{arch}.c"),
            "int pool = 7;\n",
            &["-O1"],
        );
        let dylib = t.path(&format!("libpool_{arch}.dylib"));
        link(&reference, arch, &root, &dylib, &[&provider], &["-dylib", "-install_name", "/usr/lib/libpool.dylib"]);
        for (policy, flags) in [
            ("default", &["-dead_strip", "-dead_strip_dylibs"][..]),
            ("explicit", &["-dead_strip", "-dead_strip_dylibs", "-commons", "ignore_dylibs"][..]),
        ] {
            for (who, program) in [("reference", &reference), ("bald", &bald_executable())] {
                let image = t.path(&format!("dead_common_{who}_{arch}_{policy}"));
                link(program, arch, &root, &image, &[&main, &common, &dylib], flags);
                assert!(
                    loads(&image).iter().all(|(_, name)| name != "/usr/lib/libpool.dylib"),
                    "{who} {arch} {policy}: the native common resolved pool before GC; no dylib reference exists"
                );
            }
        }
    }
}
