//! PE COMDAT reachability and its interaction with debug/import metadata.
use bald_test_support::{bald_executable, pe::*};
use std::{path::Path, process::Command};

fn run(command: &mut Command) -> String {
    let out = command.output().unwrap();
    assert!(
        out.status.success(),
        "{command:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn bald(t: &P, output: &str, objects: &[&Path], flags: &[&str]) {
    run(Command::new(bald_executable())
        .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path(output))
        .args(flags)
        .args(objects));
}

#[test]
fn gc_removes_dead_code_data_unwind_and_debug_contributions() {
    if !tools()
        || Command::new("llvm-pdbutil")
            .arg("--version")
            .output()
            .is_err()
    {
        eprintln!("skipping: LLVM PE/PDB tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc_flags("x86_64-pc-windows-msvc", "gc.c", r#"
volatile unsigned char unused_blob[65536] = {171};
__declspec(noinline) int unused_function(int n) { volatile int frame[4]; frame[0]=n; return frame[0]+unused_blob[n&65535]; }
__declspec(noinline) int live_function(int n) { volatile int frame[4]; frame[0]=n; return frame[0]+1; }
int mainCRTStartup(void) { return live_function(41); }
"#, &["-O0", "-ffunction-sections", "-fdata-sections", "-g", "-gcodeview"]);
    bald(&t, "all.exe", &[&obj], &["--no-gc-sections"]);
    let pdb = t.path("gc.pdb");
    bald(
        &t,
        "gc.exe",
        &[&obj],
        &["--gc-sections", "--pdb", pdb.to_str().unwrap()],
    );
    assert!(
        std::fs::metadata(t.path("all.exe")).unwrap().len()
            > std::fs::metadata(t.path("gc.exe")).unwrap().len() + 60_000
    );
    let dump = run(Command::new("llvm-pdbutil")
        .args(["dump", "-publics", "-globals", "-symbols"])
        .arg(&pdb));
    assert!(dump.contains("live_function"));
    assert!(!dump.contains("unused_function"), "{dump}");
    assert!(!dump.contains("unused_blob"), "{dump}");
    if Command::new("lld-link").arg("--version").output().is_ok() {
        run(Command::new("lld-link")
            .args([
                "/entry:mainCRTStartup",
                "/subsystem:console",
                "/nodefaultlib",
                "/opt:ref",
                "/opt:noicf",
            ])
            .arg(format!("/out:{}", t.path("lld.exe").display()))
            .arg(&obj));
        let unwind_count = |path: &Path| {
            run(Command::new("llvm-readobj").arg("--unwind").arg(path))
                .matches("RuntimeFunction {")
                .count()
        };
        assert_eq!(
            unwind_count(&t.path("gc.exe")),
            unwind_count(&t.path("lld.exe"))
        );
    }
    if cfg!(windows) && Command::new("cl").arg("/?").output().is_ok() {
        let msvc = t.path("msvc.obj");
        run(Command::new("cl")
            .args(["/nologo", "/c", "/Od", "/Z7", "/Zl", "/GS-", "/Gy", "/Gw"])
            .arg(format!("/Fo{}", msvc.display()))
            .arg(t.path("gc.c")));
        let pdb = t.path("msvc.pdb");
        bald(
            &t,
            "msvc.exe",
            &[&msvc],
            &["/OPT:REF,NOICF", "--pdb", pdb.to_str().unwrap()],
        );
        let dump = run(Command::new("llvm-pdbutil")
            .args(["dump", "-publics", "-globals", "-symbols"])
            .arg(pdb));
        assert!(dump.contains("live_function"));
        assert!(!dump.contains("unused_function"), "{dump}");
        assert!(!dump.contains("unused_blob"), "{dump}");
        assert_eq!(
            Command::new(t.path("msvc.exe")).status().unwrap().code(),
            Some(42)
        );
    }
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("gc.exe")).status().unwrap().code(),
            Some(42)
        );
    }
}

#[test]
fn gc_preserves_forced_exported_and_alias_targets() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "roots.c",
        r#"
#pragma comment(linker, "/include:forced")
#pragma comment(linker, "/alternatename:missing=fallback")
__declspec(noinline) int forced(void) { return 11; }
__declspec(dllexport) int exported(void) { return 12; }
int aliased_export(void) { return 13; }
__declspec(noinline) int fallback(void) { return 42; }
int missing(void);
int mainCRTStartup(void) { return missing(); }
"#,
        &["-O0", "-ffunction-sections", "-g", "-gcodeview"],
    );
    let pdb = t.path("roots.pdb");
    bald(
        &t,
        "roots.exe",
        &[&obj],
        &[
            "--gc-sections",
            "--export",
            "renamed=aliased_export",
            "--pdb",
            pdb.to_str().unwrap(),
        ],
    );
    let dump = run(Command::new("llvm-pdbutil")
        .args(["dump", "-publics"])
        .arg(pdb));
    for name in ["forced", "exported", "aliased_export", "fallback"] {
        assert!(dump.contains(name), "missing {name}: {dump}");
    }
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("roots.exe")).status().unwrap().code(),
            Some(42)
        );
    }
}

#[test]
fn gc_does_not_follow_relocations_in_dead_functions() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "dead.c",
        r#"
int unavailable(void);
int unused_function(void) { return unavailable(); }
int mainCRTStartup(void) { return 42; }
"#,
        &["-O0", "-ffunction-sections"],
    );
    bald(&t, "dead.exe", &[&obj], &["--gc-sections"]);
    let out = Command::new(bald_executable())
        .args(["--no-fork", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("all.exe"))
        .arg("--no-gc-sections")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(String::from_utf8_lossy(&out.stderr).contains("unavailable"));
}

#[test]
fn pe_rejects_requested_safe_icf_instead_of_ignoring_it() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc("icf.c", "int mainCRTStartup(void) { return 42; }");
    let out = Command::new(bald_executable())
        .args(["--no-fork", "--icf=safe", "-e", "mainCRTStartup", "-o"])
        .arg(t.path("icf.exe"))
        .arg(obj)
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr)
            .contains("address-significance-aware safe ICF is not implemented")
    );
}

#[test]
fn gc_keeps_strong_comdat_data_that_overrides_an_earlier_common() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let common = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "common.c",
        "int shared;",
        &["-fcommon"],
    );
    let strong = t.cc_flags(
        "x86_64-pc-windows-msvc",
        "strong.c",
        "int shared = 42;",
        &["-fdata-sections"],
    );
    let entry = t.cc(
        "entry.c",
        "extern int shared; int mainCRTStartup(void) { return shared; }",
    );
    bald(&t, "common.exe", &[&common, &strong, &entry], &["/OPT:REF"]);
    let sections = run(Command::new("llvm-readobj")
        .arg("--sections")
        .arg(t.path("common.exe")));
    assert!(
        sections.contains("Name: .data"),
        "strong definition was replaced by an uninitialized common: {sections}"
    );
    if cfg!(windows) {
        assert_eq!(
            Command::new(t.path("common.exe")).status().unwrap().code(),
            Some(42)
        );
    }
}

#[test]
fn associative_debug_relocations_do_not_keep_data_alive() {
    if !tools() {
        eprintln!("skipping: LLVM PE tools unavailable");
        return;
    }
    let t = P::new();
    let obj = t.cc(
        "debug-root.s",
        r#"
.section .text$entry,"xr",discard,mainCRTStartup
.globl mainCRTStartup
mainCRTStartup:
movl $42, %eax
retq
.section .data$dead,"dw",discard,debug_only
.globl debug_only
debug_only:
.long 171
.space 65532
.section .debug$S,"dr",associative,mainCRTStartup
.long 4
.long 0xf1
.long 16
.short 14
.short 0x110d
.long 0x74
.secrel32 debug_only
.secidx debug_only
.asciz "x"
"#,
    );
    bald(&t, "debug-root.exe", &[&obj], &["--gc-sections"]);
    assert!(std::fs::metadata(t.path("debug-root.exe")).unwrap().len() < 10_000);
}
