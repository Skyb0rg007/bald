#![cfg(target_os = "linux")]
//! Round-35 audit of the GNU PROVIDE repairs (da6cdc742 chained PROVIDE
//! activation, ff0a147a7 positional readiness, 49d34ae04 LTO rescans) and
//! 2fced2a5d (LLD init priorities under augmentation scripts).

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::available;

fn tools(names: &[&str]) -> bool {
    for name in names {
        if !available(name) {
            eprintln!("skipping: {name} is not available");
            return false;
        }
    }
    true
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.env("BALD_CACHE", "0").output().expect("spawn tool");
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn reference_gnu_ld() -> Option<PathBuf> {
    let path = std::env::var_os("BALD_REFERENCE_GNU_LD")
        .map_or_else(|| PathBuf::from("/opt/bald-test/binutils-2.44/bin/ld"), PathBuf::from);
    path.exists().then_some(path)
}

/// A directory holding `ld`, for `gcc -B<dir>`.
fn linker_dir(root: &Path, name: &str, target: &Path) -> PathBuf {
    let dir = root.join(name);
    std::fs::create_dir_all(&dir).expect("linker dir");
    std::os::unix::fs::symlink(target, dir.join("ld")).expect("symlink ld");
    dir
}

/// Builds `main.o` (calls `handler`) and `libsupport.a` holding `generic.o`
/// and `fallback.o`, each with a constructor that prints its member name,
/// then links `main.o <script> libsupport.a` with GNU ld 2.44 and bald for
/// every script spelling and returns `(spelling, GNU output, bald output)`.
fn chain_outputs(statements: &str) -> Option<Vec<(String, String, String)>> {
    if !tools(&["gcc", "ar"]) {
        return None;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return None;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let files = [
        (
            "main.c",
            "#include <stdio.h>\nextern void handler(void);\n\
             int main(void) { puts(\"main\"); handler(); return 0; }\n",
        ),
        (
            "generic.c",
            "#include <stdio.h>\n\
             __attribute__((constructor)) static void ctor(void) { puts(\"ctor generic\"); }\n\
             void generic(void) { puts(\"generic\"); }\n",
        ),
        (
            "fallback.c",
            "#include <stdio.h>\n\
             __attribute__((constructor)) static void ctor(void) { puts(\"ctor fallback\"); }\n\
             void fallback(void) { puts(\"fallback\"); }\n",
        ),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write source");
    }
    std::fs::write(dir.join("defaults.ld"), format!("{statements}\n")).expect("write script");
    std::fs::write(
        dir.join("insert.ld"),
        format!("SECTIONS\n{{\n  .text.extra : {{ *(.text.extra) }}\n  {statements}\n}}\nINSERT AFTER .text;\n"),
    )
    .expect("write script");
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c", "generic.c", "fallback.c"]), "gcc -c");
    run_ok(Command::new("ar").current_dir(dir).args(["rcs", "libsupport.a", "generic.o", "fallback.o"]), "ar");
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    let mut results = Vec::new();
    for script in ["defaults.ld", "-T,insert.ld"] {
        let mut outputs = Vec::new();
        for (side, ld_dir) in [("ref", &ref_dir), ("bald", &bald_dir)] {
            let exe = dir.join(format!("{side}.out"));
            run_ok(
                Command::new("gcc")
                    .current_dir(dir)
                    .arg(format!("-B{}", ld_dir.display()))
                    .args(["main.o", &format!("-Wl,{script}"), "libsupport.a", "-o"])
                    .arg(&exe),
                &format!("{side} link with {script}"),
            );
            let run = run_ok(&mut Command::new(&exe), &format!("{side} run"));
            outputs.push(String::from_utf8_lossy(&run.stdout).into_owned());
        }
        let bald = outputs.pop().unwrap();
        results.push((script.to_owned(), outputs.pop().unwrap(), bald));
    }
    Some(results)
}

/// Severity: runtime. Input: real-script (the implicit-script / INSERT
/// fragment default chain `PROVIDE(handler = fallback); PROVIDE(fallback =
/// generic);` ahead of a support archive that also has a `fallback`
/// member; audit34_r34script::a34_script_03 shape with constructors, found
/// by re-running round-27 PROVIDE fuzzer shapes in C).
///
/// Rule (GNU ld 2.44, x86-64 and aarch64; implicit script and INSERT
/// fragment; -pie/-no-pie): `handler`'s PROVIDE is active and its
/// expression references `fallback`, which activates `PROVIDE(fallback =
/// generic)`; but `generic` is not defined yet when `libsupport.a` is
/// scanned, so `fallback` is still undefined there and `fallback.o` IS
/// extracted (map: "libsupport.a(fallback.o) (fallback)"), its constructor
/// runs, and the active PROVIDE still gives `fallback` = `handler` =
/// `generic`: GNU ld prints `ctor generic`, `ctor fallback`, `main`,
/// `generic`. A direct object reference to `fallback` with only
/// `PROVIDE(fallback = generic)` behaves the same in both linkers.
///
/// bald binds `handler` to `generic` too but never extracts `fallback.o`:
/// its constructor (and any registration it performs) does not run.
/// da6cdc742 ("Activate chained PROVIDEs before expression-driven archive
/// extraction") made an accepted default swallow the expression-only
/// demand while its RHS waits ("An accepted default owns expression-only
/// demand even while its RHS waits"; its unit test asserts the archive's
/// `fallback` is selected only when `generic` is not read), which GNU ld
/// does not do.
///
/// Likely: `crates/bald-resolve-script-opening/src/lib.rs` (the
/// `entry.expression` early return added by da6cdc742).
#[test]
fn gnu_chained_provide_whose_value_waits_still_extracts_the_member_its_expression_references() {
    let Some(results) = chain_outputs("PROVIDE(handler = fallback); PROVIDE(fallback = generic);") else {
        return;
    };
    for (script, reference, bald) in results {
        assert_eq!(reference, "ctor generic\nctor fallback\nmain\ngeneric\n", "GNU ld 2.44 with {script}");
        assert_eq!(bald, reference, "{script}: GNU ld extracts libsupport.a(fallback.o) for the expression reference");
    }
}

/// Severity: runtime. Input: real-script (the same defaults written in the
/// other order, `PROVIDE(fallback = generic); PROVIDE(handler =
/// fallback);`, or split over two implicit scripts in that order).
///
/// Rule (GNU ld 2.44, x86-64 and aarch64; implicit script and INSERT
/// fragment; -pie/-static, with or without -flto): a PROVIDE is opened at
/// its own statement. When `PROVIDE(fallback = generic)` is reached nothing
/// references `fallback` yet, so it is not activated and `generic` is not
/// referenced; the later `handler` PROVIDE then references `fallback`,
/// `libsupport.a(fallback.o)` defines it and the earlier PROVIDE never
/// applies. GNU ld extracts only `fallback.o` and prints `ctor fallback`,
/// `main`, `fallback`.
///
/// bald binds `handler` to `fallback` as well but also extracts `generic.o`
/// (prints `ctor generic` first): a later PROVIDE's expression activates
/// the earlier PROVIDE retroactively, and its RHS pulls an archive member
/// GNU ld leaves out (an extra constructor, extra code and its
/// dependencies).
///
/// Likely: `crates/bald-resolve-extract-expressions/src/lib.rs` `expand`
/// (da6cdc742 records each active PROVIDE's reads as references without
/// regard to the later read position).
#[test]
fn gnu_provide_referenced_only_by_a_later_provide_stays_inactive_at_its_own_position() {
    let Some(results) = chain_outputs("PROVIDE(fallback = generic); PROVIDE(handler = fallback);") else {
        return;
    };
    for (script, reference, bald) in results {
        assert_eq!(reference, "ctor fallback\nmain\nfallback\n", "GNU ld 2.44 with {script}");
        assert_eq!(bald, reference, "{script}: GNU ld leaves libsupport.a(generic.o) out");
    }
}

/// Severity: wrong-output (layout: the `.stack` section and the value the
/// program reads differ). Input: real-script (a component `INSERT` fragment
/// that adds a `.stack` section with an overridable default size, given
/// before the project's complete `-T` board script, a copy of `ld
/// --verbose` that sets `__stack_size` itself); sfz29 fuzzer seed 3402
/// (`PROVIDE(v1 = DEFINED(v3) ? v3 + 1 : 0x20000)` in an INSERT fragment,
/// `v1 = 0x5;` in the full script), still diverging after the round-34
/// repairs, reduced.
///
/// Rule (GNU ld 2.44, x86-64 and aarch64; PROVIDE or PROVIDE_HIDDEN; the
/// full script's assignment outside or inside `SECTIONS`): `gcc -no-pie
/// main.o -Wl,-T,stack.ld -Wl,-T,board.ld`. The fragment's statements are
/// opened at their own command-line position, before `board.ld` is read:
/// `__stack_size` is referenced and undefined there, so the PROVIDE is
/// taken (GNU marks it provided) and keeps assigning after `INSERT` moves
/// it behind `board.ld`'s `__stack_size = 0x4000;`. GNU ld 2.44: the
/// program prints `stack=0x800` and `.stack` is 0x800 bytes. With the
/// fragment after an implicit `__stack_size = 0x4000;` script or a
/// `--defsym`, and with the fragment applied to the default script, bald
/// matches GNU ld.
///
/// bald: `__stack_size` = 0x4000 and a 0x4000-byte `.stack`: the INSERT
/// slice's PROVIDE is decided at its inserted position inside the later
/// full script, where the name is already defined. The same happens
/// without a full script when a later statement names the symbol again
/// (sfz29 seed 3467, reduced): `gcc main.o -Wl,-T,frag.ld o0.o later.ld`
/// with `frag.ld` = `SECTIONS { PROVIDE(v2 = 0x800000); } INSERT BEFORE
/// .text;`, `o0.o` defining `char v2[16]` and `later.ld` =
/// `PROVIDE(v2 = 0x4e);` gives GNU ld `v2` = 0x800000 and bald `o0.o`'s
/// `v2` (without `later.ld` both give 0x800000).
///
/// Likely: `crates/bald-args-defsym-order/src/implicit.rs` /
/// `crates/bald-elf-provide-facts` (the opening position of an INSERT
/// slice that precedes a full `-T` script).
#[test]
fn gnu_insert_fragment_provide_opened_before_the_full_script_keeps_its_value() {
    if !tools(&["gcc", "readelf"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let verbose = run_ok(Command::new(&reference).arg("--verbose"), "ld --verbose");
    let text = String::from_utf8_lossy(&verbose.stdout);
    let parts: Vec<&str> = text.split("==================================================").collect();
    assert!(parts.len() >= 3, "ld --verbose prints its default script");
    let default: String =
        parts[1].lines().filter(|line| !line.contains("SEARCH_DIR")).map(|line| format!("{line}\n")).collect();
    assert!(default.contains("\nSECTIONS\n{\n"), "default script layout");
    std::fs::write(
        dir.join("board.ld"),
        default.replacen("\nSECTIONS\n{\n", "\n__stack_size = 0x4000;\nSECTIONS\n{\n", 1),
    )
    .expect("write board.ld");
    std::fs::write(
        dir.join("stack.ld"),
        "SECTIONS\n{\n  PROVIDE(__stack_size = 0x800);\n  .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; }\n}\n\
         INSERT AFTER .bss;\n",
    )
    .expect("write stack.ld");
    std::fs::write(
        dir.join("main.c"),
        "#include <stdio.h>\nextern char __stack_size[];\n\
         int main(void) { printf(\"stack=%#lx\\n\", (unsigned long)__stack_size); return 0; }\n",
    )
    .expect("write main.c");
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c"]), "gcc -c");
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    let mut outputs = Vec::new();
    for (side, ld_dir) in [("ref", &ref_dir), ("bald", &bald_dir)] {
        let exe = dir.join(format!("{side}.out"));
        run_ok(
            Command::new("gcc")
                .current_dir(dir)
                .arg(format!("-B{}", ld_dir.display()))
                .args(["-no-pie", "main.o", "-Wl,-T,stack.ld", "-Wl,-T,board.ld", "-o"])
                .arg(&exe),
            &format!("{side} link"),
        );
        let run = run_ok(&mut Command::new(&exe), &format!("{side} run"));
        let sections = run_ok(Command::new("readelf").arg("-SW").arg(&exe), "readelf -S");
        let size = String::from_utf8_lossy(&sections.stdout)
            .lines()
            .find(|line| line.contains(" .stack "))
            .and_then(|line| line.split_whitespace().rev().nth(5).map(str::to_owned))
            .unwrap_or_default();
        outputs.push(format!("{}.stack size {size}", String::from_utf8_lossy(&run.stdout)));
    }
    assert_eq!(outputs[0], "stack=0x800\n.stack size 000800", "GNU ld 2.44 keeps the fragment's opened PROVIDE");
    assert_eq!(outputs[1], outputs[0], "the INSERT fragment's PROVIDE was taken before board.ld assigned __stack_size");
}

/// Severity: wrong-output. Input: real-script (a component `INSERT`
/// fragment `stack.ld` that adds a `.stack` section sized by
/// `__stack_size = 0x800;`, and the project's implicit `defaults.ld`
/// computing `__stack_reserve = DEFINED(__stack_size) ? __stack_size :
/// 0x2000;`, the a34_script_06 shape with a second name); sfz29 fuzzer seed
/// 3464 (`v0 = DEFINED(v3) ? v3 + 1 : 0x80000;` in an INSERT fragment,
/// `v2 = DEFINED(v0) ? v0 + 1 : 0x30000;` in a later implicit script),
/// still diverging after the round-34 repairs, reduced.
///
/// Rule (GNU ld 2.44, x86-64 and aarch64; `-no-pie`/`-pie`; an implicit
/// script or `--defsym` of the same expression): `gcc main.o -Wl,-T,stack.ld
/// defaults.ld`. DEFINED observes the statements executed before it in
/// layout order; the fragment's assignment runs inside the default script
/// after `.bss`, behind the top-level `defaults.ld` statement, so
/// `DEFINED(__stack_size)` is false there: GNU ld 2.44 prints
/// `reserve=0x2000`. (A plain read `v2 = v0 + 1;` and a PROVIDE in the
/// fragment match in bald.)
///
/// bald prints `reserve=0x800`: the DEFINED test sees the fragment's
/// assignment from its command-line (source) position. 5e34fdb01 fixed this
/// only for a self-default (`self.assignment == Some(name)` in
/// `LayoutEnv`'s DEFINED, so a34_script_06 passes); the same source-order
/// fact still answers DEFINED for every other name.
///
/// Likely: `crates/bald-layout-script-state/src/lib.rs` (`observed_defined`
/// facts consulted by DEFINED for INSERT assignments that run later in
/// layout order).
#[test]
fn gnu_defined_of_another_name_assigned_by_an_earlier_insert_fragment_follows_layout_order() {
    if !tools(&["gcc"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    for (name, text) in [
        (
            "stack.ld",
            "SECTIONS\n{\n  __stack_size = 0x800;\n  .stack (NOLOAD) : { . = ALIGN(16); . += __stack_size; }\n}\n\
             INSERT AFTER .bss;\n",
        ),
        ("defaults.ld", "__stack_reserve = DEFINED(__stack_size) ? __stack_size : 0x2000;\n"),
        (
            "main.c",
            "#include <stdio.h>\nextern char __stack_reserve[];\n\
             int main(void) { printf(\"reserve=%#lx\\n\", (unsigned long)__stack_reserve); return 0; }\n",
        ),
    ] {
        std::fs::write(dir.join(name), text).expect("write input");
    }
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c"]), "gcc -c");
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    for script in ["defaults.ld", "-Wl,--defsym=__stack_reserve=DEFINED(__stack_size)?__stack_size:0x2000"] {
        let mut outputs = Vec::new();
        for (side, ld_dir) in [("ref", &ref_dir), ("bald", &bald_dir)] {
            let exe = dir.join(format!("{side}.out"));
            run_ok(
                Command::new("gcc")
                    .current_dir(dir)
                    .arg(format!("-B{}", ld_dir.display()))
                    .args(["-no-pie", "main.o", "-Wl,-T,stack.ld", script, "-o"])
                    .arg(&exe),
                &format!("{side} link"),
            );
            let run = run_ok(&mut Command::new(&exe), &format!("{side} run"));
            outputs.push(String::from_utf8_lossy(&run.stdout).into_owned());
        }
        assert_eq!(outputs[0], "reserve=0x2000\n", "GNU ld 2.44 with {script}");
        assert_eq!(outputs[1], outputs[0], "{script}: the fragment's assignment runs after the top-level DEFINED test");
    }
}
