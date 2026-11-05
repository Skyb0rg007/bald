#![cfg(target_os = "linux")]
//! Round-13 differential fuzzing of relocatable links: random multi-file C/C++
//! programs, partially linked in groups with `-r` (with `--gc-sections -u`,
//! `-X`/`-x`, `--strip-debug`, a `module.lds`-like script, `--whole-archive`,
//! nesting) and then linked into a program, must behave like the direct link
//! and like the reference linker's own `-r` pipeline.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn run_ok(command: &mut Command, what: &str) -> String {
    let out = command.env("BALD_CACHE", "0").output().unwrap_or_else(|e| panic!("{what}: {e}"));
    assert!(out.status.success(), "{what}: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path
}

/// bald with the GNU personality (`ld`).
fn gnu_ld(dir: &Path) -> PathBuf {
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = write(dir, name, source);
    let obj = src.with_extension("o");
    run_ok(Command::new("gcc").args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), "gcc -c");
    obj
}

/// Severity: runtime. Input: compiler-generated + real-script:linux
/// `scripts/module.lds` (shape).
///
/// Rule (GNU ld 2.44, `-r --gc-sections`): `SHT_INIT_ARRAY`, `SHT_FINI_ARRAY`
/// and `SHT_PREINIT_ARRAY` input sections are GC roots of a relocatable link
/// whether or not a `-T` script replaces the default one (ld keeps
/// `.init_array`, `.fini_array` and `.preinit_array` for a script that only
/// says `.text : { *(.text*) }`, and for Linux's `module.lds` shape
/// `.init_array 0 : { *(SORT(.init_array.*)) *(.init_array) }`). bald's GNU
/// personality keeps them without a script and with an `INSERT` script, but
/// with a replacing `SECTIONS` script it collects every constructor array
/// (`--print-gc-sections`: "removing unused section '.init_array'"). The
/// partial object therefore has no constructors: the final program (linked
/// by GNU ld or bald) never runs them, so C `__attribute__((constructor))`
/// functions and C++ static initializers silently do not run. Found by the
/// round-13 `-r` fuzzer (C++ globals with constructors, priorities, a
/// `module.lds`-like script and `--gc-sections -u<exports>`); ld.lld mode and
/// LLD 23 keep them. Likely `crates/bald-section-class/src/lib.rs`
/// (`keeps_pin_with_script`: a replacing GNU script keeps only RETAIN and
/// notes, also in `-r`).
#[test]
fn gnu_partial_gc_with_script_keeps_constructor_arrays() {
    if !have("gcc") {
        eprintln!("skipping: gcc missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let obj = compile(
        d,
        "a.c",
        "int printf(const char *, ...);\nint n;\n\
         __attribute__((constructor(150))) static void early(void) { n += 1; }\n\
         __attribute__((constructor)) static void late(void) { n += 10; }\n\
         int main(void) { printf(\"%d\\n\", n); return 0; }\n",
        &["-O1"],
    );
    let script = write(
        d,
        "module.lds",
        "SECTIONS {\n  .text : { *(.text .text.[0-9a-zA-Z_]*) }\n  \
         .init_array 0 : ALIGN(8) { *(SORT(.init_array.*)) *(.init_array) }\n}\n",
    );
    let partial = d.join("p.o");
    run_ok(
        Command::new(gnu_ld(d))
            .args(["-r", "--gc-sections", "-u", "main", "-T"])
            .arg(&script)
            .arg(&obj)
            .arg("-o")
            .arg(&partial),
        "bald -r --gc-sections -T",
    );
    let sections = run_ok(Command::new("readelf").arg("-SW").arg(&partial), "readelf -S");
    let exe = d.join("p");
    run_ok(Command::new("gcc").arg(&partial).arg("-o").arg(&exe), "gcc final link");
    let output = run_ok(&mut Command::new(&exe), "run");
    assert_eq!(
        output.trim(),
        "11",
        "constructors of the partial object did not run (GNU ld 2.44 keeps .init_array: prints 11)\n{sections}"
    );
}

/// Severity: wrong-output. Input: compiler-generated.
///
/// Rule (GNU ld 2.44, `-r --gc-sections`): a debug-section relocation
/// against a collected input section is dropped (the field stays 0, the
/// tombstone a final link would also write), so the collected code's CU
/// claims no address range. Here `a.c`'s `static int helper` (only used by
/// the unreferenced `unused_a`) is collected and `b.c` has a live
/// `static int helper` in a same-named `-ffunction-sections` section
/// `.text.helper`. bald's GNU personality redirects `a.c`'s
/// `.debug_aranges`/`DW_AT_low_pc`/line-table relocations to the output
/// `.text.helper` (now holding only `b.c`'s body): after the final link
/// `a.c`'s CU claims `b.c`'s helper, and `addr2line`/`llvm-symbolizer`/gdb
/// attribute that code to `a.c:1` instead of `b.c:5`. GNU ld's partial
/// object (and bald's own direct `--gc-sections` link, and ld.lld mode)
/// give `b.c:5`. Found by the round-13 `-r` fuzzer as extra
/// `R_X86_64_64 .text.<name>` debug relocations in `-r --gc-sections`
/// outputs (also with same-named weak functions in two files); distinct from
/// F1544 (globals of collected sections), this is the section-symbol path.
#[test]
fn gnu_partial_gc_does_not_redirect_collected_debug_ranges_to_a_namesake_section() {
    if !have("gcc") || !have("addr2line") || !have("nm") {
        eprintln!("skipping: gcc/addr2line/nm missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let flags = ["-g", "-O0", "-ffunction-sections"];
    let a = compile(
        d,
        "a.c",
        "static int helper(int x) { return x * 7; }\nint unused_a(int x) { return helper(x); }\n",
        &flags,
    );
    let b = compile(
        d,
        "b.c",
        "int puts(const char *);\n\n\n\nstatic int helper(int x) { return x + 1; }\n\
         int main(void) { return helper(41) - 42; }\n",
        &flags,
    );
    let partial = d.join("p.o");
    run_ok(
        Command::new(gnu_ld(d)).args(["-r", "--gc-sections", "-u", "main"]).arg(&a).arg(&b).arg("-o").arg(&partial),
        "bald -r --gc-sections",
    );
    let exe = d.join("p");
    run_ok(Command::new("gcc").arg(&partial).arg("-o").arg(&exe), "gcc final link");
    let symbols = run_ok(Command::new("nm").arg(&exe), "nm");
    let address = symbols
        .lines()
        .find(|line| line.ends_with(" helper"))
        .and_then(|line| line.split_whitespace().next())
        .unwrap_or_else(|| panic!("helper missing:\n{symbols}"))
        .to_string();
    let line = run_ok(Command::new("addr2line").arg("-e").arg(&exe).arg(format!("0x{address}")), "addr2line");
    let relocs = run_ok(Command::new("readelf").arg("-rW").arg(&partial), "readelf -r");
    assert!(
        line.trim().ends_with("b.c:5"),
        "live helper attributed to {} (GNU ld 2.44: b.c:5); partial relocations:\n{relocs}",
        line.trim()
    );
}

#[cfg(target_arch = "x86_64")]
#[test]
fn gnu_partial_gc_keeps_array_types_but_final_replacing_script_keeps_its_own_roots() {
    if !have("gcc") || !have("readelf") {
        eprintln!("skipping: gcc/readelf missing");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let d = dir.path();
    let object = compile(
        d,
        "typed.s",
        ".text\n.global main\nmain: ret\ninit: ret\nfini: ret\npre: ret\nlegacy: ret\n.section .custom_init,\"aw\",@init_array\n.quad init\n.section .custom_fini,\"aw\",@fini_array\n.quad fini\n.section .custom_pre,\"aw\",@preinit_array\n.quad pre\n.section .ctors,\"aw\",@progbits\n.quad legacy\n.section .note.GNU-stack,\"\",@progbits\n",
        &[],
    );
    let script = write(d, "roots.lds", "SECTIONS { . = 0x400000; .text : { *(.text*) } }\n");
    for partial in [false, true] {
        let output = d.join(if partial { "partial.o" } else { "final" });
        let mut command = Command::new(gnu_ld(d));
        command.args(["--gc-sections", "-e", "main", "-T"]).arg(&script).arg(&object).arg("-o").arg(&output);
        if partial {
            command.args(["-r", "-u", "main"]);
        }
        run_ok(&mut command, "GNU script array roots");
        let sections = run_ok(Command::new("readelf").arg("-SW").arg(&output), "readelf array roots");
        for (name, kind) in
            [(".custom_init", "INIT_ARRAY"), (".custom_fini", "FINI_ARRAY"), (".custom_pre", "PREINIT_ARRAY")]
        {
            assert_eq!(sections.lines().any(|line| line.contains(name) && line.contains(kind)), partial, "{sections}");
        }
        assert!(!sections.contains(".ctors"), "a replacing script has no KEEP for legacy .ctors: {sections}");
    }
}
