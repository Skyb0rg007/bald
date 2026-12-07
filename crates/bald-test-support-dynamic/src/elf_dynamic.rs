use std::path::PathBuf;
use std::process::Command;

use crate::elf_core::{TestDir, output_ok};
use crate::elf_libc::bald_as_ld;

/// Build a shared library with bald (via gcc -B), returning its path.
pub fn bald_shared_lib(t: &TestDir, name: &str, src_name: &str, source: &str, extra: &[&str]) -> PathBuf {
    let libsrc = t.path(src_name);
    std::fs::write(&libsrc, source).unwrap();
    let so = t.path(name);
    let bdir = bald_as_ld(t);
    output_ok(
        Command::new("gcc")
            .arg(format!("-B{}", bdir.display()))
            .args(["-shared", "-fpic", "-o"])
            .arg(&so)
            .arg(&libsrc)
            .args(extra),
        "bald -shared",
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
        r"
int hook(void) { return 1; }
int tunable = 10;
int call_hook(void) { return hook(); }          /* intra-library call     */
int read_tunable(void) { return tunable; }      /* intra-library data ref */
",
        bsymbolic,
    );
    let presrc = t.path("pre.c");
    std::fs::write(&presrc, "int hook(void) { return 5; }\nint tunable = 20;\n").unwrap();
    let pre = t.path("libpre.so");
    output_ok(Command::new("gcc").args(["-shared", "-fpic", "-o"]).arg(&pre).arg(&presrc), "gcc -shared");

    let mainsrc = t.path("main.c");
    std::fs::write(
        &mainsrc,
        "int call_hook(void); int read_tunable(void);\nint main(void) { return call_hook() * 10 + read_tunable(); }\n",
    )
    .unwrap();
    let dir = t.dir.path().to_str().unwrap().to_string();
    let exe = t.path("m.out");
    output_ok(Command::new("gcc").arg("-o").arg(&exe).arg(&mainsrc).args(["-L", &dir, "-lhooked"]), "gcc");

    let plain = Command::new(&exe).env("LD_LIBRARY_PATH", &dir).output().unwrap();
    let preloaded = Command::new(&exe).env("LD_LIBRARY_PATH", &dir).env("LD_PRELOAD", &pre).output().unwrap();
    (plain.status.code().unwrap(), preloaded.status.code().unwrap())
}

/// A library `name` of the Clang selected by PATH (`LLVMgold.so`,
/// `libLTO.so`). Clang's own search finds one only where a distribution links
/// it into a shared `lib` (Ubuntu's unversioned `llvm` package); otherwise it
/// is in that Clang's installation (`/usr/lib/llvm-18/bin/clang` → `lib/`).
pub fn clang_file(name: &str) -> Option<PathBuf> {
    let output = Command::new("clang").arg(format!("-print-file-name={name}")).output().ok()?;
    let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
    if output.status.success() && path.is_file() {
        return Some(path);
    }
    let clang = std::env::split_paths(&std::env::var_os("PATH")?).map(|dir| dir.join("clang")).find(|p| p.is_file())?;
    let beside = clang.canonicalize().ok()?.parent()?.parent()?.join("lib").join(name);
    beside.is_file().then_some(beside)
}

/// GCC's LTO plugin, as `gcc -flto` hands it to the linker. GCC installs it
/// among its programs, where `-print-prog-name` finds it; Debian also links it
/// into the library directory that `-print-file-name` searches.
pub fn gcc_lto_plugin_path() -> Option<PathBuf> {
    ["-print-file-name=liblto_plugin.so", "-print-prog-name=liblto_plugin.so"].into_iter().find_map(|query| {
        let output = Command::new("gcc").arg(query).output().ok()?;
        let path = PathBuf::from(String::from_utf8_lossy(&output.stdout).trim());
        (output.status.success() && path.is_file()).then_some(path)
    })
}

/// The gold plugin belonging to the Clang selected by PATH.
pub fn clang_llvmgold_path() -> Option<PathBuf> {
    clang_file("LLVMgold.so")
}

/// Query clang's own gold plugin so extracted SDKs exercise raw-bitcode LTO.
pub fn clang_llvmgold_available() -> bool {
    clang_llvmgold_path().is_some()
}
