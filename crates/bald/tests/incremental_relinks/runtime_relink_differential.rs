#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-incrrun-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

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

/// A weak undefined reference binds to a definition that any object in the link
/// provides (ELF gABI symbol resolution; GNU ld 2.42 and LLD 23 alike).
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

/// An executable's `R_X86_64_IRELATIVE` relocations name resolvers the loader
/// calls at start-up, so an image that no longer defines the indirect function
/// must not keep its relocation (or its export), and the resolver it names must
/// still be code.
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

/// Every call to a defined function reaches its code. A re-placing patch keeps
/// a moved function's address when it moves to another changed object, so the
/// code at and around that address must stay live for as long as anything calls
/// it.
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

/// An executable's definition of a name that a linked shared library also
/// defines goes to `.dynsym`, so that it interposes on the library's own
/// (preemptible) references.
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

/// A symbol's visibility is the most constraining one any object gives it (ELF
/// gABI). Once no object declares `shared_fn` hidden, it is a
/// default-visibility definition of a name a linked shared library defines, so
/// the executable exports it and it interposes on the library's calls.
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
            log.contains("a dropped undefined visibility needs a full link")
                || log.contains("loses the view that hid it"),
            "expected visibility fallback:\n{log}"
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
