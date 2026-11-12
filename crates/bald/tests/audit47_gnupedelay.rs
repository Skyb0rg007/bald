//! Delay-loaded imports in bald's GNU PE personality must keep working once
//! `.idata` is read-only. GNU ld 2.44 made `.idata` read-only (binutils
//! commit db00f6c3, PR 32264, matching Microsoft's linker) but left
//! `dlltool -y` delay-import address slots in it, so every delay-loaded call
//! faulted in the delay-load helper (PR 32675). The upstream fix places
//! delay-import data in its own writable `.didata` section. This test pins
//! the working behaviour while `audit34_pegnu::gnu_pe_idata_is_read_only`
//! moves bald's `.idata` to the 2.44 flags.
#![cfg(target_os = "linux")]

use bald_test_support_pe::pe::{P, has, output_with_timeout, pe_command};
use std::path::Path;
use std::process::Command;
use std::time::Duration;

fn ok(command: &mut Command) {
    let output = command.output().unwrap();
    assert!(output.status.success(), "{command:?}: {}", String::from_utf8_lossy(&output.stderr));
}

/// The arguments `x86_64-w64-mingw32-gcc` passes to collect2 for `args`,
/// without the LTO plugin options (bald drives no GCC plugin for PE).
fn collect2_args(dir: &Path, args: &[&str]) -> Vec<String> {
    let output = Command::new("x86_64-w64-mingw32-gcc").current_dir(dir).arg("-###").args(args).output().unwrap();
    let text = String::from_utf8_lossy(&output.stderr);
    let line = text.lines().find(|line| line.contains("collect2")).expect("collect2 line in gcc -### output");
    let mut words = Vec::new();
    let mut rest = line.trim();
    while !rest.is_empty() {
        let word = if let Some(quoted) = rest.strip_prefix('"') {
            let end = quoted.find('"').unwrap();
            rest = &quoted[end + 1..];
            quoted[..end].to_string()
        } else {
            let end = rest.find(' ').unwrap_or(rest.len());
            let word = rest[..end].to_string();
            rest = &rest[end..];
            word
        };
        words.push(word);
        rest = rest.trim_start();
    }
    let mut out = Vec::new();
    let mut skip = false;
    for word in words.into_iter().skip(1) {
        if skip {
            skip = false;
        } else if word == "-plugin" {
            skip = true;
        } else if !word.starts_with("-plugin-opt") {
            out.push(word);
        }
    }
    out
}

/// Severity: runtime. Input: compiler-generated (MinGW gcc objects and a
/// `dlltool -y` delay-import library). The delay-load helper writes the
/// resolved address into the delay-import address slot on the first call, so
/// that slot must lie in a writable section whatever `.idata`'s flags are.
/// bald's GNU personality must link a program calling `answer` through a
/// delay-import library so that it runs and exits with `answer(1)` = 42.
/// GNU ld 2.44 itself puts the slot in read-only `.idata` and the program
/// faults on the write; the later binutils fix uses a writable `.didata`.
#[test]
fn gnu_pe_delay_loaded_call_writes_its_address_slot() {
    let tools = ["x86_64-w64-mingw32-gcc", "x86_64-w64-mingw32-dlltool"];
    if !tools.iter().all(|tool| has(tool)) {
        eprintln!("skipping: MinGW gcc/dlltool not installed");
        return;
    }
    let t = P::new();
    std::fs::write(t.path("lib.c"), "__declspec(dllexport) int answer(int x) { return x + 41; }\n").unwrap();
    std::fs::write(t.path("main.c"), "int answer(int);\nint main(void) { return answer(1); }\n").unwrap();
    std::fs::write(t.path("d.def"), "LIBRARY dlib.dll\nEXPORTS\nanswer\n").unwrap();
    let dir = t.dir.path();
    ok(Command::new("x86_64-w64-mingw32-gcc").current_dir(dir).args(["-shared", "-o", "dlib.dll", "lib.c"]));
    ok(Command::new("x86_64-w64-mingw32-dlltool").current_dir(dir).args(["-d", "d.def", "-y", "libdlib_delay.a"]));
    ok(Command::new("x86_64-w64-mingw32-gcc").current_dir(dir).args(["-c", "main.c"]));

    let args = collect2_args(dir, &["main.o", "-L.", "-ldlib_delay", "-o", "a.exe"]);
    ok(Command::new(bald_test_support_base::bald_executable())
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .arg("--no-fork")
        .args(&args));

    let Some(mut command) = pe_command(&t.path("a.exe")) else {
        eprintln!("skipping run: no Wine");
        return;
    };
    command.current_dir(dir).env("WINEDLLOVERRIDES", "winedbg.exe=d");
    let (output, timed_out) = output_with_timeout(&mut command, Duration::from_secs(120));
    assert!(!timed_out, "a.exe did not finish");
    assert_eq!(output.status.code(), Some(42), "delay-loaded answer(1): {}", String::from_utf8_lossy(&output.stderr));
}
