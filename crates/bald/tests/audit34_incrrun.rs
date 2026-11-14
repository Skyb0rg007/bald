#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
//! Round-34 audit (round 17, strict criteria): run-time differential of
//! incremental relinks (INCRRUN). Each test links a program with
//! `--incremental`, edits one object, relinks it so that bald takes a
//! re-placing patch, and runs the result beside a cold link of the same
//! objects (`BALD_CACHE=0`, same flags). Every test runs both programs.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-incrrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding an `ld` symlink to bald, for `gcc -B`.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    let link = bin.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    bin
}

fn compile(dir: &Path, name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(format!("{name}.c"));
    let _ = std::fs::remove_file(&src);
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let _ = std::fs::remove_file(&obj);
    let out = Command::new("gcc").args(flags).arg("-c").arg(&src).arg("-o").arg(&obj).output().unwrap();
    assert!(out.status.success(), "gcc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links `objects` with gcc driving bald, always with `--incremental`;
/// `cache` false links cold (`BALD_CACHE=0`). Returns bald's `--stats` log.
fn link(dir: &Path, flags: &[&str], objects: &[&Path], out: &Path, cache: bool) -> String {
    let mut cmd = Command::new("gcc");
    cmd.current_dir(dir).arg("-B").arg(bald_bin(dir)).args(flags).args(objects).arg("-o").arg(out);
    cmd.args(["-Wl,--incremental", "-Wl,--no-fork", "-Wl,--stats"]);
    if !cache {
        cmd.env("BALD_CACHE", "0");
    }
    let o = cmd.output().unwrap();
    let log = String::from_utf8_lossy(&o.stderr).into_owned();
    assert!(o.status.success(), "link: {log}");
    log
}

/// Exit status (or signal) and standard output of a program.
fn run(exe: &Path) -> (String, String) {
    use std::os::unix::process::ExitStatusExt;
    let o = Command::new(exe).output().unwrap();
    let status = match (o.status.code(), o.status.signal()) {
        (Some(code), _) => format!("exit {code}"),
        (None, Some(signal)) => format!("signal {signal}"),
        (None, None) => "unknown".into(),
    };
    (status, String::from_utf8_lossy(&o.stdout).into_owned())
}

/// Links `before` incrementally, swaps in `after` for the object named
/// `edited`, relinks, and returns (relink log, relinked run, cold run).
fn relink_and_compare(
    tag: &str,
    flags: (&[&str], &str),
    sources: &[(&str, &str)],
    edited: (&str, &str),
) -> (String, (String, String), (String, String)) {
    let dir = scratch(tag);
    let cflags = ["-O1", flags.1, "-ffunction-sections", "-fdata-sections"];
    let objects: Vec<PathBuf> = sources.iter().map(|(name, src)| compile(&dir, name, src, &cflags)).collect();
    let objects: Vec<&Path> = objects.iter().map(PathBuf::as_path).collect();
    let exe = dir.join("out");
    link(&dir, flags.0, &objects, &exe, true);
    compile(&dir, edited.0, edited.1, &cflags);
    let log = link(&dir, flags.0, &objects, &exe, true);
    let fresh = dir.join("cold");
    link(&dir, flags.0, &objects, &fresh, false);
    let result = (log, run(&exe), run(&fresh));
    let _ = std::fs::remove_dir_all(&dir);
    result
}

const WEAK_MAIN: &str = r#"#include <stdio.h>
extern int hook(void) __attribute__((weak));
int other(void);
int main(void) { printf("hook=%d other=%d\n", hook ? hook() : -1, other()); return 0; }
"#;
const WEAK_LIB_BEFORE: &str = "int other(void) { return 7; }\n";
const WEAK_LIB_AFTER: &str = "int hook(void) { return 99; }\nint other(void) { return 7; }\n";

/// Severity: wrong-output (category A: the relinked program behaves
/// differently from a cold link of the same objects).
///
/// Reference rule: a weak undefined reference binds to a definition that any
/// object in the link provides (ELF gABI symbol resolution; GNU ld 2.42 and
/// LLD 23 alike). A cold bald link of the edited objects prints
/// `hook=99 other=7`.
///
/// Repro: x86-64 `-no-pie`. `main.o` tests `hook ? hook() : -1` for a weak
/// undefined `hook`; `lib.o` defines only `other`. Link with
/// `--incremental`, then edit only lib.c to also define `hook` and relink.
/// The relink is a re-placing patch (`replace-link`): the unchanged `main.o`
/// keeps the full link's binding of `hook` to 0 (`mov $0x0`), so the
/// program prints `hook=-1`. PIE links decline correctly ("hook is bound in
/// unchanged code": the image imports it) and static-PIE links decline with
/// "hook previously resolved to undefined".
///
/// Offending function: `bald-elf-replace-relink/src/complete.rs`
/// `transitions`. It proves that no unchanged code bound a name the
/// changed objects newly define only from the image's `.dynsym` imports and
/// from undefined entries in the image's `.symtab`. A non-PIE executable
/// resolves a weak undefined name to 0 with neither (bald, like GNU ld,
/// writes no `.symtab` entry for it), so the unchanged binding goes unseen.
#[test]
fn a34_incrrun_01_newly_defined_weak_undefined_name_rebinds_unchanged_code() {
    let (log, relinked, cold) = relink_and_compare(
        "weakundef",
        (&["-no-pie"], "-fno-pie"),
        &[("main", WEAK_MAIN), ("lib", WEAK_LIB_BEFORE)],
        ("lib", WEAK_LIB_AFTER),
    );
    assert_eq!(cold, ("exit 0".to_string(), "hook=99 other=7\n".to_string()), "cold link");
    assert_eq!(relinked, cold, "the relinked program differs from the cold link; relink log:\n{log}");
    assert!(log.contains("hook was unresolved in unchanged code"), "expected binding fallback:\n{log}");
}

const IFUNC_MAIN: &str =
    "#include <stdio.h>\nint get(void);\nint main(void) { printf(\"get=%d\\n\", get()); return 0; }\n";
const IFUNC_LIB_BEFORE: &str = r#"static int impl(void) { return 42; }
static int (*resolve(void))(void) { return impl; }
int ifn(void) __attribute__((ifunc("resolve")));
int get(void) { return ifn() + 1; }
"#;
const IFUNC_LIB_AFTER: &str = "int get(void) { return 1; }\n";

/// Severity: crash (category A: the relinked program is killed by SIGTRAP
/// in the dynamic loader before `main`; the cold link prints `get=1`).
///
/// Reference rule: an executable's `R_X86_64_IRELATIVE` relocations name
/// resolvers the loader calls at start-up, so an image that no longer
/// defines the indirect function must not keep its relocation (or its
/// export), and the resolver it names must still be code. A cold bald link,
/// like GNU ld 2.42, of the edited objects has no IRELATIVE and runs.
///
/// Repro: x86-64 `-no-pie -Wl,--export-dynamic`. `lib.o` defines the
/// IFUNC `ifn` and `get`, which calls it; link with `--incremental`. Edit
/// lib.c so that it defines only `get` (no `ifn`) and relink. The relink is
/// a re-placing patch (`replace-link`). It frees lib.o's old code, which
/// held the resolver, filling it with `int3`, but keeps `.rela.plt`'s
/// `R_X86_64_IRELATIVE` naming it and keeps `ifn` in `.dynsym`. ld.so runs
/// the resolver and the program dies with SIGTRAP. Without
/// `--export-dynamic` (no canonical PLT address) the same edit declines
/// with "an old indirect function needs a full link".
///
/// Offending function: `bald-elf-replace-old/src/lib.rs` `from_cache`
/// keeps a global in the changed object's `Old::globals` only when its
/// `.symtab` value lies in that object's own sections. An exported
/// non-PIE IFUNC's value is its canonical `.iplt` entry, so `ifn` is left
/// out, and `bald-elf-replace-relink/src/complete.rs` (`transitions`'
/// "an old indirect function" check and `complete`'s "the image exports …,
/// which goes" check) never sees that the edit drops it.
#[test]
fn a34_incrrun_02_dropping_an_exported_ifunc_keeps_its_irelative_on_freed_code() {
    let (log, relinked, cold) = relink_and_compare(
        "ifunc",
        (&["-no-pie", "-Wl,--export-dynamic"], "-fno-pie"),
        &[("main", IFUNC_MAIN), ("lib", IFUNC_LIB_BEFORE)],
        ("lib", IFUNC_LIB_AFTER),
    );
    assert_eq!(cold, ("exit 0".to_string(), "get=1\n".to_string()), "cold link");
    assert_eq!(relinked, cold, "the relinked program differs from the cold link; relink log:\n{log}");
    assert!(log.contains("an old indirect function needs a full link"), "expected IFUNC fallback:\n{log}");
}

const ETEXT_MAIN: &str = r#"#include <stdio.h>
#include <stdint.h>
extern char __executable_start[], __etext[];
void *gptr(void);
int gval(int);
int main(void) {
    uintptr_t p = (uintptr_t)gptr();
    printf("in-text=%d v=%d\n", p >= (uintptr_t)__executable_start && p < (uintptr_t)__etext, gval(1));
    return 0;
}
"#;
const ETEXT_LIB_BEFORE: &str = r#"static int g(int x) { return x + 1; }
int (*volatile gp)(int) = g;
void *gptr(void) { return (void *)gp; }
int gval(int x) { return gp(x); }
"#;
const ETEXT_LIB_AFTER: &str = r#"static int g(int x) {
    volatile int s = 0;
    for (int i = 0; i < x + 40; i++) s += i * i ^ x;
    if (s == 12345) s++;
    return x + 2 + s * 0;
}
int (*volatile gp)(int) = g;
void *gptr(void) { return (void *)gp; }
int gval(int x) { return gp(x); }
"#;

/// Severity: wrong-output (category A: the relinked program behaves
/// differently from a cold link of the same objects).
///
/// Reference rule: GNU ld's default x86-64 script defines `__etext`,
/// `_etext` and `etext` together at the end of the text, so every function
/// the program has lies in `[__executable_start, __etext)`. GNU ld 2.42 and
/// a cold bald link print `in-text=1 v=3`.
///
/// Repro: x86-64 `-pie`, `-no-pie` or `-static-pie`. The unchanged `main.o`
/// checks a `lib.o` static function's address against `__etext`. Link
/// with `--incremental`, grow the static function in lib.c and relink. The
/// relink is a re-placing patch (`replace-link`) that moves the function to
/// its code segment above the image; `main.o` keeps the full link's
/// `__etext`, so the program prints `in-text=0`. The same edit with `etext`
/// or `_etext` in place of `__etext` declines ("etext is bound in unchanged
/// code").
///
/// Offending function: `bald-elf-replace-relink/src/complete.rs`
/// `transitions`: its list of bound symbols whose unchanged readers force a
/// full link has `etext` and `_etext` but not `__etext`.
#[test]
fn a34_incrrun_03_unchanged_reader_of_dunder_etext_sees_moved_code_outside_text() {
    // Retain the original loop and exercise deterministic byte growth too;
    // both must reach the text-bound proof, not an unrelated alignment decline.
    let filler =
        ETEXT_LIB_BEFORE.replace("return x + 1;", "__asm__ volatile(\".rept 128; nop; .endr\"); return x + 2;");
    let mut wrong = Vec::new();
    for (growth, after) in [("loop", ETEXT_LIB_AFTER), ("filler", filler.as_str())] {
        for flags in [(&["-pie"][..], "-fPIE"), (&["-no-pie"][..], "-fno-pie")] {
            let (log, relinked, cold) =
                relink_and_compare("etext", flags, &[("main", ETEXT_MAIN), ("lib", ETEXT_LIB_BEFORE)], ("lib", after));
            assert_eq!(
                cold,
                ("exit 0".to_string(), "in-text=1 v=3\n".to_string()),
                "{growth} {:?}: cold link",
                flags.0
            );
            assert!(
                log.contains("__etext is bound in unchanged code"),
                "{growth} {:?}: expected text-bound fallback:\n{log}",
                flags.0
            );
            if relinked != cold {
                wrong.push(format!("{growth} {:?}: relinked {relinked:?}, cold {cold:?}; relink log:\n{log}", flags.0));
            }
        }
    }
    assert!(wrong.is_empty(), "the relinked program differs from the cold link:\n{}", wrong.join("\n"));
}

/// A function body with `n` volatile steps, so that it is large enough to
/// keep a thunk when it moves.
fn grown(name: &str, k: u32, n: u32) -> String {
    let steps: String =
        (0..n).map(|j| format!("{{ volatile int t{j} = x * {}; x ^= t{j} >> {}; }} ", k + j, j % 5)).collect();
    format!("int {name}(int x) {{ {steps}return x * 3 + {k}; }}\n")
}

const MOVE_MAIN: &str = r#"#include <stdio.h>
int f1(int); int f6(int); int f2(int);
int main(void) { printf("f1=%d f6=%d f2=%d\n", f1(5), f6(5), f2(5)); return 0; }
"#;
const MOVE_B: &str = "int f1(int);\nint f2(int x) { return x + f1(x & 3); }\n";
const ANCHOR: &str = "int anchor(void) { return 0; }\n";
const RECEIVER_MAIN: &str = r#"#include <stdio.h>
int f3(int); int f6(int);
int main(void) { printf("f3=%d f6=%d\n", f3(5), f6(5)); return 0; }
"#;
const RECEIVER_A: &str = "int anchor_a(void) { return 1; }\n";
const RECEIVER_B: &str = "int f6(int x) { return x * 3 + 107; }\nint anchor_b(void) { return 2; }\n";

/// Severity: crash (category A: the relinked program dies with SIGTRAP
/// calling `f6`; the cold link of the same objects runs and prints its
/// values).
///
/// Reference rule: every call to a defined function reaches its code. A
/// re-placing patch keeps a moved function's address ("A name keeps its
/// address when it moves to another changed object",
/// `docs/elf-incremental.md`), so the code at and around that address must
/// stay live for as long as anything calls it.
///
/// Repro: x86-64 `-no-pie` or `-pie`, `--incremental`. Two sequences, each
/// a full link, then two re-placing patches (`replace-link`):
/// * Donor re-patched. Full link: `a.o` defines `f1`, `f6` and `anchor`;
///   `b.o` defines `f2`. Move `f6` from a.c to b.c and relink: `f6` keeps
///   its address inside `a.o`'s old text, where it now belongs to `b.o`.
///   Then change only a constant in a.c's `f1` and relink: the patch frees
///   all of `a.o`'s old text it does not reuse, `f6`'s slot included, and
///   fills it with `int3`.
/// * Receiver re-patched. Full link: `b.o` defines `f3`, `f6` and
///   `anchor_b`; `a.o` defines `anchor_a`. Move `f3` from b.c to a.c and
///   relink: `f3` keeps its address inside `b.o`'s text. Then change only a
///   constant in a.c's `f3` and relink: the patch frees the old range it
///   records for `a.o`, which covers `b.o`'s `f6` beside `f3`, and fills it
///   with `int3`.
/// In both, `main`'s call to `f6` traps.
///
/// Offending function: `bald-elf-replace-plan/src/lib.rs` `plan`: `freed`
/// is `old.replaced()` of the changed objects minus only the ranges this
/// patch reuses (`reused`). After a name moves between objects, those
/// per-object ranges cover code another object owns, and nothing excludes
/// it. `bald-elf-replace/src/apply.rs` `apply` then writes `0xcc` over it.
#[test]
fn a34_incrrun_04_repatching_an_object_traps_a_function_an_earlier_patch_moved_out_of_it() {
    let donor_a = [
        format!("{}{}{ANCHOR}", grown("f1", 494, 4), grown("f6", 453, 8)),
        format!("{}{ANCHOR}", grown("f1", 494, 4)),
        format!("{}{ANCHOR}", grown("f1", 756, 4)),
    ];
    let donor_b = [MOVE_B.to_string(), format!("{MOVE_B}{}", grown("f6", 453, 8))];
    let receiver_a = [
        RECEIVER_A.to_string(),
        format!("int f3(int x) {{ return x * 3 + 268; }}\n{RECEIVER_A}"),
        format!("int f3(int x) {{ return x * 3 + 681; }}\n{RECEIVER_A}"),
    ];
    let receiver_b = [format!("int f3(int x) {{ return x * 3 + 268; }}\n{RECEIVER_B}"), RECEIVER_B.to_string()];
    let mut wrong = Vec::new();
    for (case, main_src, a_steps, b_steps) in
        [("donor", MOVE_MAIN, &donor_a, &donor_b), ("receiver", RECEIVER_MAIN, &receiver_a, &receiver_b)]
    {
        for (flag, cflag) in [("-no-pie", "-fno-pie"), ("-pie", "-fPIE")] {
            let dir = scratch(&format!("move-{case}{flag}"));
            let cflags = ["-O1", cflag];
            let main = compile(&dir, "main", main_src, &cflags);
            let a = compile(&dir, "a", &a_steps[0], &cflags);
            let b = compile(&dir, "b", &b_steps[0], &cflags);
            let unrelated = compile(&dir, "unrelated", "int unrelated(void){return 1;}\n", &cflags);
            let exe = dir.join("out");
            let objects = [main.as_path(), a.as_path(), b.as_path(), unrelated.as_path()];
            link(&dir, &[flag], &objects, &exe, true);
            compile(&dir, "a", &a_steps[1], &cflags);
            compile(&dir, "b", &b_steps[1], &cflags);
            let moved = link(&dir, &[flag], &objects, &exe, true);
            let after_move = run(&exe);
            compile(&dir, "unrelated", "int unrelated(void){return 2;}\n", &cflags);
            let safe = link(&dir, &[flag], &objects, &exe, true);
            assert!(
                safe.contains("replace-link") || safe.contains("patch-link"),
                "unrelated edit must still patch:\n{safe}"
            );
            assert_eq!(run(&exe), after_move, "{case} {flag}: unrelated edit after donation");
            compile(&dir, "a", &a_steps[2], &cflags);
            let log = link(&dir, &[flag], &objects, &exe, true);
            let fresh = dir.join("cold");
            link(&dir, &[flag], &objects, &fresh, false);
            let (relinked, cold) = (run(&exe), run(&fresh));
            let _ = std::fs::remove_dir_all(&dir);
            assert_eq!(after_move.0, "exit 0", "{case} {flag}: after the move; relink log:\n{moved}");
            assert!(moved.contains("replace-link"), "{case} {flag}: first donation must patch:\n{moved}");
            assert!(log.contains("after a donation"), "{case} {flag}: expected ownership fallback:\n{log}");
            assert_eq!(cold.0, "exit 0", "{case} {flag}: cold link");
            if relinked != cold {
                wrong.push(format!("{case} {flag}: relinked {relinked:?}, cold {cold:?}; relink log:\n{log}"));
            }
        }
    }
    assert!(wrong.is_empty(), "the relinked program differs from the cold link:\n{}", wrong.join("\n"));
}

const INTERPOSE_LIB: &str = "int foo(void) { return 1; }\nint callfoo(void) { return foo() * 10; }\n";
const INTERPOSE_MAIN: &str = r#"#include <stdio.h>
int callfoo(void); int other(void);
int main(void) { printf("callfoo=%d other=%d\n", callfoo(), other()); return 0; }
"#;
const INTERPOSE_BEFORE: &str = "int other(void) { return 3; }\n";
const INTERPOSE_AFTER: &str = "int foo(void) { return 2; }\nint other(void) { return 3; }\n";

/// Severity: wrong-output (category A: the relinked program behaves
/// differently from a cold link of the same objects).
///
/// Reference rule: an executable's definition of a name that a linked
/// shared library also defines goes to `.dynsym`, so that it interposes on
/// the library's own (preemptible) references. GNU ld 2.42 and ld.lld 18
/// export `foo` here, and so does a cold bald link: the library's `callfoo`
/// calls the executable's `foo` and the program prints `callfoo=20`.
///
/// Repro: x86-64 `-pie` or `-no-pie`. `libl.so` defines `foo` and
/// `callfoo`, which calls `foo` through its PLT. Link `main.o b.o -ll` with
/// `--incremental`, then edit only b.c to also define `foo` and relink. The
/// relink is a re-placing patch (`replace-link`) that defines `foo` in the
/// image but does not export it, so `callfoo` still binds to the library's
/// `foo` and the program prints `callfoo=10`. (A name a library leaves
/// undefined declines correctly: "the image would export bar to a shared
/// library".)
///
/// Offending function: `bald-elf-replace-relink/src/complete.rs`
/// `transitions`. A new visible global is refused only when a shared
/// library has it undefined (`dsos.undefined`); in the `dsos.defined` loop
/// the new names are skipped (`!new.contains(&name)`), so a new definition
/// that a library also defines is accepted without the export.
#[test]
fn a34_incrrun_05_new_definition_of_a_library_defined_name_does_not_interpose() {
    let mut wrong = Vec::new();
    for (flag, cflag) in [("-pie", "-fPIE"), ("-no-pie", "-fno-pie")] {
        let dir = scratch(&format!("interpose{flag}"));
        let lib_src = dir.join("l.c");
        std::fs::write(&lib_src, INTERPOSE_LIB).unwrap();
        let built = Command::new("gcc")
            .args(["-shared", "-fPIC", "-O1", "-o"])
            .arg(dir.join("libl.so"))
            .arg(&lib_src)
            .status()
            .unwrap();
        assert!(built.success(), "building libl.so");
        let search = format!("-L{}", dir.display());
        let rpath = format!("-Wl,-rpath,{}", dir.display());
        let flags = [flag, search.as_str(), rpath.as_str()];
        let cflags = ["-O1", cflag];
        let main = compile(&dir, "main", INTERPOSE_MAIN, &cflags);
        let b = compile(&dir, "b", INTERPOSE_BEFORE, &cflags);
        let lib = Path::new("-ll");
        let objects = [main.as_path(), b.as_path(), lib];
        let exe = dir.join("out");
        link(&dir, &flags, &objects, &exe, true);
        compile(&dir, "b", INTERPOSE_AFTER, &cflags);
        let log = link(&dir, &flags, &objects, &exe, true);
        let fresh = dir.join("cold");
        link(&dir, &flags, &objects, &fresh, false);
        let (relinked, cold) = (run(&exe), run(&fresh));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cold, ("exit 0".to_string(), "callfoo=20 other=3\n".to_string()), "{flag}: cold link");
        assert!(
            log.contains("the image would export foo over a shared-library definition"),
            "expected export fallback:\n{log}"
        );
        if relinked != cold {
            wrong.push(format!("{flag}: relinked {relinked:?}, cold {cold:?}; relink log:\n{log}"));
        }
    }
    assert!(wrong.is_empty(), "the relinked program differs from the cold link:\n{}", wrong.join("\n"));
}

const UNHIDE_LIB: &str = "int shared_fn(void) { return 1; }\nint callsf(void) { return shared_fn() * 10; }\n";
const UNHIDE_MAIN: &str = r#"#include <stdio.h>
int callsf(void); int other(void);
int shared_fn(void) { return 2; }
int main(void) { printf("callsf=%d other=%d\n", callsf(), other()); return 0; }
"#;
const UNHIDE_BEFORE: &str =
    "__attribute__((visibility(\"hidden\"))) int shared_fn(void);\nint other(void) { return shared_fn() + 1; }\n";
const UNHIDE_AFTER: &str = "int other(void) { return 3; }\n";

/// Severity: wrong-output (category A: the relinked program behaves
/// differently from a cold link of the same objects).
///
/// Reference rule: a symbol's visibility is the most constraining one any
/// object gives it (ELF gABI). Once no object declares `shared_fn` hidden,
/// it is a default-visibility definition of a name a linked shared library
/// defines, so the executable exports it and it interposes on the
/// library's calls. GNU ld 2.42, ld.lld 18 and a cold bald link all print
/// `callsf=20`.
///
/// Repro: x86-64 `-pie` or `-no-pie`. `main.o` defines `shared_fn`; `b.o`
/// declares it hidden and calls it, so the first link keeps it out of
/// `.dynsym`; `libl.so` defines `shared_fn` and `callsf`, which calls it
/// through its PLT. Edit only b.c to drop the hidden declaration and
/// relink: the relink is a re-placing patch (`replace-link`) that leaves
/// `shared_fn` unexported, so the program prints `callsf=10`.
///
/// Offending function: `bald-elf-replace-imports/src/lib.rs`
/// `Visibility::prove` (added by `eeecf5f0e6`). For a hidden undefined
/// reference that goes, it refuses only when the image exports the name or
/// a shared library has it undefined (`shelf.dsos(&freed)?.undefined`); a
/// library that defines the name is not considered. (The same omission as
/// A34-INCRRUN-05, in a separate check.)
#[test]
fn a34_incrrun_06_dropping_a_hidden_reference_does_not_export_a_library_defined_name() {
    let mut wrong = Vec::new();
    for (flag, cflag) in [("-pie", "-fPIE"), ("-no-pie", "-fno-pie")] {
        let dir = scratch(&format!("unhide{flag}"));
        let lib_src = dir.join("l.c");
        std::fs::write(&lib_src, UNHIDE_LIB).unwrap();
        let built = Command::new("gcc")
            .args(["-shared", "-fPIC", "-O1", "-o"])
            .arg(dir.join("libl.so"))
            .arg(&lib_src)
            .status()
            .unwrap();
        assert!(built.success(), "building libl.so");
        let search = format!("-L{}", dir.display());
        let rpath = format!("-Wl,-rpath,{}", dir.display());
        let flags = [flag, search.as_str(), rpath.as_str()];
        let cflags = ["-O1", cflag];
        let main = compile(&dir, "main", UNHIDE_MAIN, &cflags);
        let b = compile(&dir, "b", UNHIDE_BEFORE, &cflags);
        let lib = Path::new("-ll");
        let objects = [main.as_path(), b.as_path(), lib];
        let exe = dir.join("out");
        link(&dir, &flags, &objects, &exe, true);
        assert_eq!(run(&exe).1, "callsf=10 other=3\n", "{flag}: first link");
        compile(&dir, "b", UNHIDE_AFTER, &cflags);
        let log = link(&dir, &flags, &objects, &exe, true);
        let fresh = dir.join("cold");
        link(&dir, &flags, &objects, &fresh, false);
        let (relinked, cold) = (run(&exe), run(&fresh));
        let _ = std::fs::remove_dir_all(&dir);
        assert_eq!(cold, ("exit 0".to_string(), "callsf=20 other=3\n".to_string()), "{flag}: cold link");
        assert!(
            ["a dropped undefined visibility needs a full link", "shared_fn loses the view that hid it"]
                .iter()
                .any(|reason| log.contains(&format!("incremental re-place declined: {reason}")))
                && log.contains("fast relink declined: proof: changed inputs are not safely patchable"),
            "expected full-link fallback after dropping the hidden reference:\n{log}"
        );
        if relinked != cold {
            wrong.push(format!("{flag}: relinked {relinked:?}, cold {cold:?}; relink log:\n{log}"));
        }
    }
    assert!(wrong.is_empty(), "the relinked program differs from the cold link:\n{}", wrong.join("\n"));
}

/// New names without unchanged readers remain safe, including a new weak
/// binding consumed only by the changed object itself.
#[test]
fn safe_code_and_new_private_bindings_still_take_replacing_patches() {
    for flags in [(&["-pie"][..], "-fPIE"), (&["-no-pie"][..], "-fno-pie")] {
        let before = if flags.1 == "-fno-pie" {
            "extern int hook(void) __attribute__((weak)); int value(void){return hook ? hook() : 7;}\n"
        } else {
            "int value(void){return 7;}\n"
        };
        let (log, relinked, cold) = relink_and_compare(
            "safe-bindings",
            flags,
            &[
                ("main", "#include <stdio.h>\nint value(void); int main(void){printf(\"%d\\n\",value());return 0;}\n"),
                ("lib", before),
            ],
            ("lib", "int hook(void){return 9;} int unused_new(void){return 11;} int value(void){return hook();}\n"),
        );
        assert_eq!(cold, ("exit 0".to_string(), "9\n".to_string()));
        assert_eq!(relinked, cold, "{log}");
        assert!(log.contains("replace-link"), "safe edit must retain re-placement:\n{log}");
    }
}

#[test]
fn unchanged_ifunc_resolvers_do_not_disable_other_objects_replacing_patches() {
    let (log, relinked, cold) = relink_and_compare(
        "safe-ifunc-owner",
        (&["-no-pie", "-Wl,--export-dynamic"], "-fno-pie"),
        &[("main", IFUNC_MAIN), ("lib", IFUNC_LIB_BEFORE), ("other", "int other(void){return 1;}\n")],
        ("other", &grown("other", 17, 8)),
    );
    assert_eq!(cold, ("exit 0".to_string(), "get=43\n".to_string()));
    assert_eq!(relinked, cold, "{log}");
    assert!(log.contains("replace-link"), "an unchanged IFUNC owner must not disable safe edits:\n{log}");
}
