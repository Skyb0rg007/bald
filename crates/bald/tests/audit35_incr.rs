//! Round-35 incremental audit: Mach-O `--incremental` patches and library
//! load-command weakness for references only dead-stripped code makes.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use bald_test_support_macho::macho::{Md, assert_success, have_tools};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A stand-in SDK with libSystem and `libp.dylib` exporting `_p1` and `_p2`.
fn sdk(t: &Md) -> PathBuf {
    let root = t.path("sdk");
    let lib = root.join("usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    let targets = "[ arm64-macos, x86_64-macos ]";
    for (file, install, symbols) in
        [("libSystem.tbd", "libSystem.B.dylib", "_puts, dyld_stub_binder"), ("libp.tbd", "libp.dylib", "_p1, _p2")]
    {
        std::fs::write(
            lib.join(file),
            format!(
                "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/{install}'\n\
                 exports:\n  - targets: {targets}\n    symbols: [ {symbols} ]\n...\n"
            ),
        )
        .unwrap();
    }
    root
}

/// Whether the image's load command for `libp.dylib` is `LC_LOAD_WEAK_DYLIB`.
fn libp_weak(image: &Path) -> bool {
    let data = std::fs::read(image).unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let mut at = 32;
    for _ in 0..u32_at(16) {
        let (cmd, size) = (u32_at(at), u32_at(at + 4) as usize);
        if cmd == 0xc || cmd == 0x8000_0018 {
            let name = &data[at + u32_at(at + 8) as usize..at + size];
            if name.split(|&b| b == 0).next().unwrap().ends_with(b"libp.dylib") {
                return cmd != 0xc;
            }
        }
        at += size;
    }
    panic!("no load command for libp.dylib in {}", image.display());
}

/// Link `main.c`, `u0.c` (`first`, then `second`) and `u1.c` with
/// `-dead_strip` against `-lp`: once with a relink cache across the edit,
/// once fresh, once with ld64.lld 23. Returns the `libp` weakness of each
/// and the cached relink's stats.
fn edit(first: &str, second: &str, u1: &str, flags: &[&str]) -> Option<(bool, bool, Option<bool>, String)> {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return None;
    }
    let t = Md::new();
    let root = sdk(&t);
    let target = ["clang", "-target", "arm64-apple-macos11"];
    let main = t.compile(&target, "main.c", "int live0(void);\nint main(void) { return live0(); }\n", &["-O1"]);
    let u1 = t.compile(&target, "u1.c", u1, &["-O1"]);
    let link = |linker: &Path, out: &Path, cache: Option<&Path>, u0: &Path| {
        let mut command = Command::new(linker);
        match cache {
            Some(cache) => command.args(["--incremental", "--no-fork", "--stats"]).env("BALD_CACHE", cache),
            None => command.env("BALD_CACHE", "0"),
        };
        let output = command
            .args(["-arch", "arm64", "-platform_version", "macos", "11.0", "11.0", "-syslibroot"])
            .arg(&root)
            .args(["-lSystem", "-lp", "-dead_strip"])
            .args(flags)
            .arg("-o")
            .arg(out)
            .arg(&main)
            .arg(u0)
            .arg(&u1)
            .output()
            .unwrap();
        assert_success(&output, "link");
        String::from_utf8_lossy(&output.stderr).into_owned()
    };
    let bald = bald_executable();
    let cache = t.path("cache");
    std::fs::create_dir_all(t.path("cached")).unwrap();
    let cached = t.path("cached/out");
    let u0 = t.compile(&target, "u0.c", first, &["-O1"]);
    link(&bald, &cached, Some(&cache), &u0);
    std::thread::sleep(std::time::Duration::from_millis(1100));
    let u0 = t.compile(&target, "u0.c", second, &["-O1"]);
    let stats = link(&bald, &cached, Some(&cache), &u0);
    let fresh = t.path("fresh");
    link(&bald, &fresh, None, &u0);
    let reference = reference_lld_path(Flavor::Ld64Lld);
    let reference = reference.is_file().then(|| {
        let out = t.path("reference");
        link(&reference, &out, None, &u0);
        libp_weak(&out)
    });
    let patch = stats.lines().filter(|line| line.contains("patch-link") || line.contains("declined")).collect();
    Some((libp_weak(&cached), libp_weak(&fresh), reference, patch))
}

const NO_P: &str = "int live0(void) { return 0; }\nint dead0(void) { return 0; }\n";
const DEAD_WEAK_P1: &str = "extern int p1(void) __attribute__((weak_import));\n\
                            int live0(void) { return 0; }\nint dead0(void) { return (int)(long)p1; }\n";

/// Severity: wrong-output. Input: compiler-generated (round-35 Mach-O
/// `--incremental` dylib fuzzer, seed 25 reduced: an arm64 executable linked
/// `-flat_namespace -dead_strip -lp` whose only libp reference is an unused
/// helper taking the address of `weak_import` `p1`, so libp is
/// `LC_LOAD_WEAK_DYLIB`; an edit deletes that helper's reference).
/// With nothing naming libp, ld64.lld 23 and bald's full link load it as an
/// ordinary `LC_LOAD_DYLIB`. The cached patch keeps `LC_LOAD_WEAK_DYLIB`.
/// The two-level-namespace form of this edit is declined ("dead-only
/// library declaration presence changed", the 6a7d05614 repair), but that
/// check and the new declaration pass in `policy::rewrite` run only for
/// two-level images and ordinals > 0, so flat-namespace images are left
/// stale (`crates/bald-macho-incr-imports/src/{policy,strength}.rs`).
#[test]
fn macho_flat_namespace_patch_restores_a_strong_load_after_the_last_dead_weak_reference_goes() {
    let Some((patched, fresh, reference, stats)) =
        edit(DEAD_WEAK_P1, NO_P, "int live1(void) { return 0; }\n", &["-flat_namespace"])
    else {
        return;
    };
    assert!(!fresh, "an unnamed libp is a strong load in a full link");
    if let Some(reference) = reference {
        assert_eq!(reference, fresh, "ld64.lld 23 agrees with bald's full link");
    }
    assert!(stats.contains("patch-link") || stats.contains("patch-plain"), "safe flat edit should patch: {stats}");
    assert_eq!(patched, fresh, "patched libp load command weak={patched}, fresh weak={fresh}: {stats}");
}
