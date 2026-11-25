#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if Command::new(tool).arg("--version").output().is_err() {
            eprintln!("skipping: {tool} missing");
            return false;
        }
    }
    true
}

fn ok(command: &mut Command, what: &str) -> Output {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{what} failed: {}", String::from_utf8_lossy(&output.stderr));
    output
}

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit10-dynopts-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(dir.join("bin")).unwrap();
    std::fs::create_dir_all(dir.join("sub")).unwrap();
    std::os::unix::fs::symlink(bald_executable(), dir.join("bin/ld")).unwrap();
    dir
}

fn gcc(dir: &Path, args: &[&str], what: &str) {
    ok(Command::new("gcc").args(args).env("BALD_CACHE", "0").current_dir(dir), what);
}

fn dynamic_entry(file: &Path, tag: &str) -> Option<String> {
    let output = ok(Command::new("readelf").arg("-dW").arg(file), "readelf -d");
    let text = String::from_utf8_lossy(&output.stdout);
    text.lines()
        .find(|line| line.contains(&format!("({tag})")))
        .and_then(|line| line.rsplit_once('[').map(|(_, rest)| rest.trim_end_matches(']').to_string()))
}

#[test]
fn depaudit_inherits_only_command_line_libraries_audits() {
    if !have(&["gcc", "readelf"]) {
        return;
    }
    let dir = scratch("depaudit");
    std::fs::write(dir.join("b.c"), "int bfn(void) { return 5; }\n").unwrap();
    std::fs::write(dir.join("a.c"), "extern int bfn(void);\nint afn(void) { return bfn(); }\n").unwrap();
    std::fs::write(dir.join("m.c"), "extern int afn(void);\nint main(void) { return afn() != 5; }\n").unwrap();
    gcc(&dir, &["-fPIC", "-c", "a.c", "b.c"], "gcc -c libraries");
    gcc(&dir, &["-c", "m.c"], "gcc -c main");
    gcc(&dir, &["-shared", "b.o", "-Wl,-soname,libb.so", "-Wl,--audit,libaudB.so", "-o", "sub/libb.so"], "libb.so");
    gcc(
        &dir,
        &["-shared", "a.o", "-Lsub", "-lb", "-Wl,-soname,liba.so", "-Wl,--audit,libaudA.so", "-o", "liba.so"],
        "liba.so",
    );
    let bin = format!("-B{}", dir.join("bin").display());
    gcc(&dir, &[&bin, "m.o", "liba.so", "-Wl,-rpath-link,sub", "-o", "prog"], "bald link");
    assert_eq!(
        dynamic_entry(&dir.join("prog"), "DEPAUDIT").as_deref(),
        Some("libaudA.so"),
        "only liba.so (on the command line) contributes its DT_AUDIT; GNU ld ignores sub/libb.so's"
    );
    let _ = std::fs::remove_dir_all(&dir);
}
