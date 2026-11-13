//! Round-36 sweep of the MinGW automatic-export, `.def` and import-library
//! rules against GNU ld 2.44 and LLD 23.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, has, run};
use std::path::{Path, PathBuf};
use std::process::Command;

/// A directory holding a symlink named `name` to bald.
fn bald_as(t: &P, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

/// The names in a DLL's export table, sorted.
fn exports(dll: &Path) -> Vec<String> {
    let text = run(Command::new("llvm-readobj").arg("--coff-exports").arg(dll));
    let mut names: Vec<String> =
        text.lines().filter_map(|line| line.trim().strip_prefix("Name: ")).map(str::to_owned).collect();
    names.sort();
    names
}

/// Severity: wrong-output. Input: compiler-generated (i686 MinGW GCC C: a
/// DLL whose API is `WINAPI` (`__stdcall`) functions `api_open`/`api_close`
/// next to internal `__stdcall`/`__fastcall` callbacks, linked with an
/// FFmpeg-style version script `LIBAPI_1 { global: api_*; local: *; };`,
/// the way projects that pass one version script on every platform link
/// their MinGW DLLs; found sweeping GNU PE auto-export filters).
/// GNU ld 2.44 (`-m i386pe`) matches the script's patterns against the
/// undecorated-underscore names as plain names, so `local: *` hides
/// `internal_callback@4` and `@internal_fast@4` and the DLL exports only
/// `api_close@4 api_open@4` (`api_close api_open` with `--kill-at`). bald
/// also exports both internal callbacks (and lists them in the import
/// library and `--output-def`): `AutoExportFilter::allows` calls
/// `VersionScript::classify`, whose ELF symbol-version handling treats any
/// name containing `@` (every stdcall/fastcall name) as a versioned
/// definition and returns `Base` when no exact pattern names it. Likely
/// `crates/bald-pe-auto-export/src/filter.rs` (`allows`) /
/// `crates/bald-version-script/src/lib.rs` (`classify_with`).
#[test]
fn gnu_i386_version_script_local_star_hides_stdcall_decorated_auto_exports() {
    if !has("i686-w64-mingw32-gcc") || !has("llvm-readobj") {
        eprintln!("skipping: the i686 MinGW toolchain or llvm-readobj is unavailable");
        return;
    }
    let t = P::new();
    std::fs::write(
        t.path("api.c"),
        "int __stdcall DllMainCRTStartup(void *h, unsigned r, void *p) { return 1; }\n\
         int __stdcall api_open(const char *path) { return path != 0; }\n\
         int __stdcall api_close(int handle) { return handle - 1; }\n\
         int __stdcall internal_callback(void *context) { return context != 0; }\n\
         int __fastcall internal_fast(int x) { return x + 1; }\n\
         int internal_helper(int x) { return x * 2; }\n",
    )
    .unwrap();
    std::fs::write(t.path("api.map"), "LIBAPI_1 {\n  global: api_*;\n  local: *;\n};\n").unwrap();
    run(Command::new("i686-w64-mingw32-gcc").current_dir(t.path("")).args(["-O2", "-c", "api.c"]));
    let reference = std::env::var_os("BALD_REFERENCE_GNU_PE_LD").map_or_else(
        || PathBuf::from("/opt/bald-test/binutils-2.44-x86_64-w64-mingw32/bin/x86_64-w64-mingw32-ld"),
        PathBuf::from,
    );
    let bald = bald_as(&t, "i686-w64-mingw32-ld");
    for (extra, expected) in [(&[][..], ["api_close@4", "api_open@4"]), (&["--kill-at"][..], ["api_close", "api_open"])]
    {
        let link = |linker: &Path, out: &str| {
            run(Command::new(linker)
                .current_dir(t.path(""))
                .args(["-m", "i386pe", "--shared", "-e", "_DllMainCRTStartup@12", "api.o"])
                .args(["--version-script", "api.map"])
                .args(extra)
                .args(["-o", out])
                .env("BALD_CACHE", "0"));
            exports(&t.path(out))
        };
        if reference.is_file() {
            assert_eq!(link(&reference, "ref.dll"), expected, "GNU ld 2.44 {extra:?}");
        }
        assert_eq!(
            link(&bald, "bald.dll"),
            expected,
            "GNU ld 2.44 hides decorated names that only `local: *` matches {extra:?}"
        );
    }
}
