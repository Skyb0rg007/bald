//! An lld-link `/incremental` patch kept a zero-initialized variable's slot
//! when a static-library member gave it an initializer. That slot lay in
//! `.data`'s zero-filled tail, past its file bytes, so the loader zeroed
//! the new contents (and the bytes were written into the next section's
//! file range). Such a patch now falls back to a full link.
use std::path::Path;
use std::process::Command;

fn available(program: &str) -> bool {
    Command::new(program).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn compile(dir: &Path, name: &str, source: &str) {
    std::fs::write(dir.join(format!("{name}.c")), source).unwrap();
    let status = Command::new("clang")
        .args(["--target=x86_64-pc-windows-msvc", "-O1", "-fdata-sections", "-c", "-o"])
        .arg(dir.join(format!("{name}.o")))
        .arg(dir.join(format!("{name}.c")))
        .status()
        .unwrap();
    assert!(status.success());
}

#[test]
fn an_initialized_patch_never_lands_in_zero_fill() {
    if !available("clang") || !available("llvm-ar") || !available("wine") {
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    compile(d, "main", "int report0(void); int report1(void);\nint run(void) { return report0() * 7 + report1(); }\n");
    compile(
        d,
        "u0",
        "int arr0[1520];\nconst char *str0 = \"sssssss\";\nint report0(void) { return arr0[0] + str0[0]; }\n",
    );
    let member = |source: &str| {
        compile(d, "u1", source);
        let _ = std::fs::remove_file(d.join("lib.a"));
        let status = Command::new("llvm-ar").arg("rcs").arg(d.join("lib.a")).arg(d.join("u1.o")).status().unwrap();
        assert!(status.success());
    };
    let link = || {
        let output = Command::new(bald_test_support_base::bald_executable())
            .current_dir(d)
            .args(["-flavor", "link", "/nodefaultlib", "/entry:run", "/subsystem:console", "/out:out.exe"])
            .args(["main.o", "u0.o", "lib.a", "/incremental"])
            .output()
            .unwrap();
        assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    };
    member("int arr1[3];\nint report1(void) { return arr1[0]; }\n");
    link();
    link();
    member("int arr1[3] = {7, 8};\nint report1(void) { return arr1[0]; }\n");
    link();
    let prefix = tempfile::tempdir().unwrap();
    let run = Command::new("wine")
        .env("WINEPREFIX", prefix.path())
        .env("WINEDEBUG", "-all")
        .env_remove("TMPDIR")
        .arg(d.join("out.exe"))
        .output()
        .unwrap();
    // (('s' * 7) + 7) & 255
    assert_eq!(run.status.code(), Some(44), "{}", String::from_utf8_lossy(&run.stderr));
}
