#![cfg(target_os = "linux")]
//! Round-24 Mach-O (ld64.lld) and WebAssembly (wasm-ld) regression sweep
//! after the native re-export override, Mach-O LTO weak-loser and lazy weak
//! Wasm data repairs, compared structurally with the pinned LLD 23.

use std::ffi::OsStr;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

/// A scratch directory, when clang, llvm-objdump and the reference `flavor`
/// exist.
fn setup(flavor: Flavor) -> Option<tempfile::TempDir> {
    for tool in ["clang", "llvm-objdump"] {
        if !tool_available(tool) {
            eprintln!("skipping: {tool} not available");
            return None;
        }
    }
    if !reference_lld_path(flavor).exists() {
        eprintln!("skipping: reference LLD not available");
        return None;
    }
    Some(tempfile::tempdir().unwrap())
}

fn compile(dir: &Path, target: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    std::fs::write(&src, source).unwrap();
    let object = dir.join(format!("{name}.o"));
    let output = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(["-O1", "-c"])
        .arg(&src)
        .arg("-o")
        .arg(&object)
        .output()
        .unwrap();
    assert!(output.status.success(), "clang: {}", String::from_utf8_lossy(&output.stderr));
    object
}

fn run(program: &Path, args: &[&OsStr], out: &Path) -> Output {
    Command::new(program)
        .env("BALD_CACHE", "0")
        .env("RUST_BACKTRACE", "0")
        .args(args)
        .arg("-o")
        .arg(out)
        .output()
        .unwrap()
}

/// The `[re-export]` lines of the export trie, as llvm-objdump prints them
/// (the source library is named from the entry's dylib ordinal).
fn reexports(image: &Path) -> Vec<String> {
    let output = Command::new("llvm-objdump").args(["--macho", "--exports-trie"]).arg(image).output().unwrap();
    String::from_utf8_lossy(&output.stdout)
        .lines()
        .filter(|line| line.contains("[re-export]"))
        .map(|line| line.trim().to_owned())
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (round-24 Mach-O
/// fuzzing of `-exported_symbols_list` with `-flat_namespace`: a shim dylib
/// whose export list names a function a linked dylib provides, the way a
/// compatibility library forwards a dependency's symbol, built with the
/// legacy libtool `-flat_namespace` flags).
///
/// A name in `-exported_symbols_list` that only a linked dylib defines is
/// re-exported: the export trie carries a re-export entry whose payload is
/// the providing library's ordinal (1-based index of its `LC_LOAD_DYLIB`),
/// which dyld follows to find the definition. `-flat_namespace` changes how
/// the image's own imports bind (ordinal -2, flat lookup) but not that
/// ordinal. ld64.lld 23 writes `[re-export] _fwd (from libdep)` for
/// `-dylib -flat_namespace shim.o libdep.tbd -exported_symbols_list`, on
/// arm64 and x86_64 (and for `-bundle`). bald writes the flat-lookup
/// ordinal (-2) into the re-export entry, which llvm-objdump shows as
/// `(from unknown)`: the entry names no load command, so dyld cannot resolve
/// `_fwd` through the shim (a re-export ordinal out of range), and clients
/// linking against the shim's exports get nothing usable. Without
/// `-flat_namespace` bald writes the right ordinal. Likely
/// `crates/bald-macho-finish/src/lib.rs` (re-export entries take
/// `import_ordinal`, which is the flat-lookup ordinal under
/// `-flat_namespace`, instead of the providing dylib's load-command index).
#[test]
fn flat_namespace_reexport_names_its_dylib_ordinal() {
    let Some(dir) = setup(Flavor::Ld64Lld) else { return };
    let dir = dir.path();
    let targets = "[ arm64-macos, x86_64-macos ]";
    let lib = dir.join("sdk/usr/lib");
    std::fs::create_dir_all(&lib).unwrap();
    std::fs::write(
        lib.join("libSystem.tbd"),
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libSystem.B.dylib'\n\
             current-version: 1351\nexports:\n  - targets: {targets}\n    symbols: [ dyld_stub_binder ]\n...\n"
        ),
    )
    .unwrap();
    let dep = dir.join("libdep.tbd");
    std::fs::write(
        &dep,
        format!(
            "--- !tapi-tbd\ntbd-version: 4\ntargets: {targets}\ninstall-name: '/usr/lib/libdep.dylib'\n\
             current-version: 1\nexports:\n  - targets: {targets}\n    symbols: [ _fwd ]\n...\n"
        ),
    )
    .unwrap();
    let list = dir.join("exports.txt");
    std::fs::write(&list, "_fwd\n_run\n").unwrap();
    let sdk = dir.join("sdk");
    let mut failures = Vec::new();
    for arch in ["arm64", "x86_64"] {
        let shim = compile(
            dir,
            &format!("{arch}-apple-macos11"),
            &format!("shim_{arch}"),
            "int fwd(int);\nint run(void) { return fwd(3); }\n",
        );
        let args = [
            OsStr::new("-arch"),
            OsStr::new(arch),
            OsStr::new("-platform_version"),
            OsStr::new("macos"),
            OsStr::new("11.0"),
            OsStr::new("13.0"),
            OsStr::new("-syslibroot"),
            sdk.as_os_str(),
            OsStr::new("-lSystem"),
            OsStr::new("-dylib"),
            OsStr::new("-install_name"),
            OsStr::new("/usr/lib/libshim.dylib"),
            OsStr::new("-flat_namespace"),
            shim.as_os_str(),
            dep.as_os_str(),
            OsStr::new("-exported_symbols_list"),
            list.as_os_str(),
        ];
        let reference = dir.join(format!("ref_{arch}.dylib"));
        let output = run(&reference_lld_path(Flavor::Ld64Lld), &args, &reference);
        assert!(output.status.success(), "ld64.lld: {}", String::from_utf8_lossy(&output.stderr));
        let expected = ["[re-export] _fwd (from libdep)"];
        assert_eq!(reexports(&reference), expected, "{arch}: reference re-exports");
        let ours = dir.join(format!("bald_{arch}.dylib"));
        let output = run(&bald_executable(), &args, &ours);
        assert!(output.status.success(), "bald: {}", String::from_utf8_lossy(&output.stderr));
        let got = reexports(&ours);
        if got != expected {
            failures.push(format!("{arch}: {got:?}"));
        }
    }
    assert!(
        failures.is_empty(),
        "under -flat_namespace the re-export of `_fwd` must still name libdep's load-command ordinal \
         (ld64.lld 23: `(from libdep)`); bald: {failures:?}"
    );
}
