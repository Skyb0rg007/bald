use std::path::{Path, PathBuf};
use std::process::Command;

use crate::elf_core::TestDir;
use crate::elf_libc::bald_as_ld;

/// Build a shared library with bald (via gcc -B), returning its path.
pub fn bald_shared_lib(
    t: &TestDir,
    name: &str,
    src_name: &str,
    source: &str,
    extra: &[&str],
) -> PathBuf {
    let libsrc = t.path(src_name);
    std::fs::write(&libsrc, source).unwrap();
    let so = t.path(name);
    let bdir = bald_as_ld(t);
    let mut cmd = Command::new("gcc");
    cmd.arg(format!("-B{}", bdir.display()));
    cmd.args(["-shared", "-fpic", "-o"]).arg(&so).arg(&libsrc);
    cmd.args(extra);
    let out = cmd.output().unwrap();
    assert!(
        out.status.success(),
        "bald -shared failed:\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
    so
}

/// Shared scaffolding for the interposition tests: a bald-built library
/// whose exported function/data are referenced by its own exported
/// entry points, an executable, and an LD_PRELOAD library that interposes
/// them. Returns the exit code with and without the preload.
pub fn interposition_outcome(bsymbolic: &[&str]) -> (i32, i32) {
    let t = TestDir::new();
    bald_shared_lib(
        &t,
        "libhooked.so",
        "hooked.c",
        r#"
int hook(void) { return 1; }
int tunable = 10;
int call_hook(void) { return hook(); }          /* intra-library call     */
int read_tunable(void) { return tunable; }      /* intra-library data ref */
"#,
        bsymbolic,
    );
    let presrc = t.path("pre.c");
    std::fs::write(&presrc, "int hook(void) { return 5; }\nint tunable = 20;\n").unwrap();
    let pre = t.path("libpre.so");
    let out = Command::new("gcc")
        .args(["-shared", "-fpic", "-o"])
        .arg(&pre)
        .arg(&presrc)
        .output()
        .unwrap();
    assert!(out.status.success());

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        "int call_hook(void); int read_tunable(void);\nint main(void) { return call_hook() * 10 + read_tunable(); }\n",
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.path("m.out");
    let out = Command::new("gcc")
        .arg("-o")
        .arg(&exe)
        .arg(&mainsrc)
        .args(["-L", &dir, "-lhooked"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    let plain = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .output()
        .unwrap();
    let preloaded = Command::new(&exe)
        .env("LD_LIBRARY_PATH", &dir)
        .env("LD_PRELOAD", &pre)
        .output()
        .unwrap();
    (
        plain.status.code().unwrap(),
        preloaded.status.code().unwrap(),
    )
}

/// Is clang installed and is its gold LTO plugin (LLVMgold.so) present? Only
/// then can we exercise the raw-bitcode LTO path.
pub fn clang_llvmgold_available() -> bool {
    let clang = Command::new("clang").arg("--version").output();
    if !clang.map(|o| o.status.success()).unwrap_or(false) {
        return false;
    }
    glob_first("/usr/lib/llvm-*/lib/LLVMgold.so").is_some()
}

/// First path matching a single `*` glob in the parent directory, if any.
pub fn glob_first(pat: &str) -> Option<PathBuf> {
    let (prefix, suffix) = pat.split_once('*')?;
    let dir = Path::new(prefix).parent()?;
    let base = Path::new(prefix).file_name()?.to_str()?;
    for e in std::fs::read_dir(dir).ok()?.flatten() {
        let name = e.file_name();
        let name = name.to_str()?;
        if name.starts_with(base) {
            let cand = e.path().join(suffix.trim_start_matches('/'));
            if cand.exists() {
                return Some(cand);
            }
        }
    }
    None
}
