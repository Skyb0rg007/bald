#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::Command;

fn tool_available(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

fn checked(command: &mut Command) -> String {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8_lossy(&output.stderr).into_owned()
}

/// Runs `exe` under wine and returns its exit code.
fn wine_exit(dir: &Path, exe: &str) -> Option<i32> {
    Command::new("wine").current_dir(dir).arg(exe).env("WINEDEBUG", "-all").output().unwrap().status.code()
}

#[test]
fn pe_patch_removing_a_linker_set_entry_leaves_no_null_slot() {
    if !tool_available("clang") || !tool_available("wine") {
        eprintln!("skipping: clang or wine not available");
        return;
    }
    let temp = tempfile::tempdir().unwrap();
    let dir = temp.path();
    std::fs::create_dir(dir.join("scratch")).unwrap();
    std::fs::write(dir.join("crt.c"), "int main(void);\nint mainCRTStartup(void) { return main(); }\n").unwrap();
    std::fs::write(
        dir.join("tab.c"),
        "typedef int (*entry)(void);\n#pragma section(\"plug$a\", read)\n#pragma section(\"plug$z\", read)\n\
         __declspec(allocate(\"plug$a\")) const entry plug_a = 0;\n\
         __declspec(allocate(\"plug$z\")) const entry plug_z = 0;\n\
         int run_plugins(void) {\n  int sum = 0;\n  for (const entry *p = &plug_a + 1; p < &plug_z; p++) sum += (*p)();\n\
           return (int)(&plug_z - &plug_a - 1) * 10 + sum;\n}\n",
    )
    .unwrap();
    let entry = |name: &str, value: u32| {
        format!(
            "typedef int (*entry)(void);\n#pragma section(\"plug$m\", read)\n\
             static int {name}(void) {{ return {value}; }}\n\
             __declspec(allocate(\"plug$m\")) __attribute__((used)) static const entry {name}_entry = {name};\n"
        )
    };
    std::fs::write(
        dir.join("main.c"),
        entry("main_plugin", 1) + "int run_plugins(void);\nint main(void) { return run_plugins(); }\n",
    )
    .unwrap();
    let compile = |source: &str, object: &str| {
        checked(Command::new("clang").current_dir(dir).args([
            "--target=x86_64-pc-windows-msvc",
            "-O1",
            "-c",
            source,
            "-o",
            object,
        ]));
    };
    compile("crt.c", "crt.o");
    compile("tab.c", "tab.o");
    compile("main.c", "main.o");
    std::fs::write(dir.join("u1.c"), entry("u1_plugin", 4) + "int u1_value = 3;\n").unwrap();
    compile("u1.c", "v1.o");
    std::fs::write(dir.join("u1.c"), "int u1_value = 3;\n").unwrap();
    compile("u1.c", "v2.o");
    let lld_link = dir.join("lld-link");
    std::os::unix::fs::symlink(bald_executable(), &lld_link).unwrap();
    let args = [
        "/nologo",
        "/machine:x64",
        "/entry:mainCRTStartup",
        "/subsystem:console",
        "/incremental",
        "/timestamp:0",
        "--no-fork",
        "--stats",
        "crt.o",
        "tab.o",
        "u1.o",
        "main.o",
    ];
    let link = |out: &str, cache: &str| {
        checked(Command::new(&lld_link).current_dir(dir).args(args).arg(format!("/out:{out}")).env("BALD_CACHE", cache))
    };
    std::fs::copy(dir.join("v1.o"), dir.join("u1.o")).unwrap();
    link("out.exe", "cache");
    assert_eq!(wine_exit(dir, "out.exe"), Some(25));
    std::thread::sleep(std::time::Duration::from_millis(1100));
    std::fs::copy(dir.join("v2.o"), dir.join("u1.o")).unwrap();
    let log = link("out.exe", "cache");
    assert!(log.contains("patch-link"), "removing a table entry should retain incremental patching: {log}");
    link("scratch/out.exe", "0");
    assert_eq!(wine_exit(dir, "scratch/out.exe"), Some(11), "fresh link");
    let reference = reference_lld_path(Flavor::LldLink);
    if reference.exists() {
        checked(Command::new(reference).current_dir(dir).args(&args[..4]).args([
            "crt.o",
            "tab.o",
            "u1.o",
            "main.o",
            "/out:ref.exe",
        ]));
        assert_eq!(wine_exit(dir, "ref.exe"), Some(11), "reference lld-link");
    }
    assert_eq!(wine_exit(dir, "out.exe"), Some(11), "patched linker set keeps the removed entry's slot: {log}");
}
