//! MinGW (GNU ld-style) links driven by gcc, checked against GNU ld.

use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::{P, pe_command, run};
use std::{path::Path, process::Command};

/// Whether `tool` runs, and a PE runner is at hand.
fn have(tool: &str) -> bool {
    let runs = |program: &str| {
        Command::new(program)
            .arg("--version")
            .output()
            .is_ok_and(|output| output.status.success())
    };
    if !runs(tool) || (cfg!(not(windows)) && !runs("wine")) {
        eprintln!("skipping: {tool} and/or a PE runner not installed");
        return false;
    }
    true
}

/// `gcc`'s own link line for `args` in `dir`, with bald as the linker.
fn gcc_bald(gcc: &str, dir: &Path, args: &[&str]) -> Command {
    let out = Command::new(gcc)
        .current_dir(dir)
        .arg("-###")
        .args(args)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stderr);
    let line = text
        .lines()
        .find(|l| l.contains("collect2"))
        .expect("gcc -### shows the link line");
    let words: Vec<&str> = line
        .split_whitespace()
        .map(|w| w.trim_matches('"'))
        .filter(|w| !w.starts_with("-plugin") && !w.ends_with("liblto_plugin.so"))
        .collect();
    let mut command = Command::new(bald_executable());
    command.current_dir(dir).args(&words[1..]);
    command
}

/// Compile `source` (named `name`) with `compiler` and its `flags` in `t`.
fn compile(t: &P, compiler: &str, name: &str, source: &str, flags: &[&str]) {
    std::fs::write(t.path(name), source).unwrap();
    run(Command::new(compiler)
        .current_dir(t.dir.path())
        .args(flags)
        .args(["-c", name]));
}

/// The standard output of `image` run in `t`'s own Wine prefix.
fn output(t: &P, image: &str) -> String {
    let out = pe_command(&t.path(image))
        .expect("PE runner")
        .env("WINEPREFIX", t.path("wineprefix"))
        .current_dir(t.dir.path())
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

/// GCC marks typeinfo COMDATs SAME_SIZE where clang marks them ANY. Like
/// lld's MinGW mode (and GNU ld, which never compares selections), a
/// GNU-style link merges the two rather than refusing the mix.
#[test]
fn gcc_and_clang_typeinfo_comdats_merge() {
    if !have("x86_64-w64-mingw32-g++") || !have("clang++") {
        return;
    }
    let t = P::new();
    let header = "#include <typeinfo>\n\
        struct Poly { virtual ~Poly() {} virtual int f() { return 1; } };\n\
        inline const char *tn() { return typeid(Poly).name(); }\n";
    compile(
        &t,
        "x86_64-w64-mingw32-g++",
        "a.cpp",
        &format!("{header}const char *ga() {{ Poly p; return tn(); }}\n"),
        &["-O1"],
    );
    compile(
        &t,
        "clang++",
        "b.cpp",
        &format!(
            "{header}#include <stdio.h>\nconst char *ga();\n\
             int main() {{ printf(\"%s %s\\n\", ga(), tn()); return 0; }}\n"
        ),
        &["--target=x86_64-w64-mingw32", "-O1"],
    );
    run(&mut gcc_bald(
        "x86_64-w64-mingw32-g++",
        t.dir.path(),
        &["-static", "a.o", "b.o", "-o", "m.exe"],
    ));
    assert_eq!(output(&t, "m.exe"), "4Poly 4Poly\r\n");
}
