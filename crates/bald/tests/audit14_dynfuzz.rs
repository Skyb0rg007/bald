//! Round-14 audit: dynamic-linking behaviour across executables and shared
//! libraries, found by differential fuzzing against GNU ld 2.44 and LLD 23.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::reference_lld_dir;
use std::path::Path;
use std::process::Command;

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

/// A program's output and its `.dynsym` names.
type Run = (String, Vec<String>);

/// A directory holding an `ld` that gcc's `-B` picks up: bald (GNU
/// personality) or the reference GNU ld.
fn ld_dir(t: &TestDir, name: &str, target: &Path) -> String {
    let dir = t.path(name);
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join("ld");
    if !link.exists() {
        std::os::unix::fs::symlink(target, &link).unwrap();
    }
    format!("-B{}/", dir.display())
}

fn gcc(t: &TestDir, args: &[&str]) {
    output_ok(Command::new("gcc").current_dir(t.dir.path()).env("BALD_CACHE", "0").args(args), "gcc");
}

fn dynsym_names(t: &TestDir, file: &str) -> Vec<String> {
    let out = output_ok(Command::new("readelf").current_dir(t.dir.path()).args(["-W", "--dyn-syms", file]), "readelf");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|l| l.split_whitespace().nth(7).map(str::to_owned))
        .collect()
}

/// Builds `libun.so` from `un.c`, `libl2.so` from `l2.c` (it needs
/// libun) and `prog` from `main.c` compiled and linked with `main_flags`
/// (after `-L<sub> -Wl,-rpath,$ORIGIN`), all with the `ld` in `bdir`;
/// returns the program's output and its `.dynsym` names.
fn build_and_run(t: &TestDir, sub: &str, bdir: &str, main_flags: &[&str]) -> Run {
    let out = t.path(sub);
    std::fs::create_dir_all(&out).unwrap();
    let o = |f: &str| format!("{sub}/{f}");
    gcc(t, &[bdir, "-shared", "-fPIC", "un.c", "-o", &o("libun.so")]);
    gcc(
        t,
        &[
            bdir,
            "-shared",
            "-fPIC",
            "l2.c",
            "-o",
            &o("libl2.so"),
            "-L",
            sub,
            "-Wl,--no-as-needed",
            "-lun",
            "-Wl,-rpath,$ORIGIN",
        ],
    );
    let prog = o("prog");
    let mut args = vec![bdir, "main.c", "-o", &prog, "-L", sub, "-Wl,-rpath,$ORIGIN"];
    args.extend_from_slice(main_flags);
    gcc(t, &args);
    let run = output_ok(&mut Command::new(out.join("prog")), "prog");
    (String::from_utf8_lossy(&run.stdout).trim().to_owned(), dynsym_names(t, &o("prog")))
}

/// Links the program with the reference GNU ld (when installed) and with
/// bald; returns both results (the reference's is `None` when missing).
fn reference_and_bald(t: &TestDir, main_flags: &[&str]) -> (Option<Run>, Run) {
    let reference = if Path::new(GNU_LD).exists() {
        let bdir = ld_dir(t, "gnu", Path::new(GNU_LD));
        Some(build_and_run(t, "ref", &bdir, main_flags))
    } else {
        eprintln!("note: {GNU_LD} missing; checking bald alone");
        None
    };
    let bdir = ld_dir(t, "bald", &bald_executable());
    (reference, build_and_run(t, "bald", &bdir, main_flags))
}

/// Severity: runtime. Input: compiler-generated (a program linked the way a
/// pkg-config `--libs` line links it, `-ll2 -lun` with the transitive
/// dependency listed after the library that needs it, under Ubuntu/Debian
/// gcc's default `--as-needed`, plus `--allow-shlib-undefined`; the program
/// happens to define a global of the same name as the transitive library;
/// found by the round-14 dynamic-linking fuzzer, x86-64 seed 10023, reduced).
///
/// GNU ld 2.44 drops the `--as-needed` `libun.so` (the program references
/// nothing in it), which removes its definitions from the link. Only when it
/// checks shared libraries' undefined references (the executable default,
/// never under `--allow-shlib-undefined`) does it load the DT_NEEDED
/// libraries of the kept `libl2.so` again, and only then does `libun.so`'s
/// definition of `counter` make the program export its own `counter`. Under
/// `--allow-shlib-undefined` GNU ld therefore leaves `counter` out of the
/// program's `.dynsym`, and libun's own reference binds to libun's variable:
/// the program prints 7. bald treats the dropped `libun.so` as kept for
/// exports whenever a kept library names it in DT_NEEDED, whatever
/// `--allow-shlib-undefined` says, so it exports the program's `counter`,
/// which interposes libun's: the program prints 1. (Without
/// `--allow-shlib-undefined` both print 1.) The same rule shows in
/// resolution: with the dropped library's definition counted, bald also
/// accepts links GNU ld refuses under `--allow-shlib-undefined`, a hidden
/// program definition a kept library references ("hidden symbol `d' in
/// main.o is referenced by DSO", seeds i386 70375, s390x 20050) and a weak
/// program reference made strong by a kept library ("undefined reference",
/// seed arm 80221).
#[test]
fn gnu_allow_shlib_undefined_dropped_as_needed_library_does_not_export_program_symbol() {
    let t = TestDir::new();
    std::fs::write(t.path("un.c"), "int counter = 7;\nint get_counter(void) { return counter; }\n").unwrap();
    std::fs::write(t.path("l2.c"), "int get_counter(void);\nint l2_fn(void) { return get_counter(); }\n").unwrap();
    std::fs::write(
        t.path("main.c"),
        "#include <stdio.h>\nint counter = 1;\nint l2_fn(void);\n\
         int main(void) { printf(\"%d\\n\", l2_fn()); return 0; }\n",
    )
    .unwrap();
    let flags = ["-Wl,--as-needed", "-ll2", "-lun", "-Wl,--allow-shlib-undefined"];
    let (reference, (out, syms)) = reference_and_bald(&t, &flags);
    if let Some((ref_out, ref_syms)) = reference {
        assert_eq!(ref_out, "7", "GNU ld reference");
        assert!(!ref_syms.iter().any(|s| s == "counter"), "GNU ld reference exports counter: {ref_syms:?}");
    }
    assert!(
        !syms.iter().any(|s| s == "counter"),
        "bald exports the program's `counter` because a dropped --as-needed library defines it: {syms:?}"
    );
    assert_eq!(out, "7", "libun's reference to its own `counter` is interposed by the program's");
}

/// Severity: runtime. Input: compiler-generated (a position-dependent
/// program, `gcc -O2 -fno-pic -no-pie`, that probes an optional feature
/// with a weak function reference, `if (feature) feature();`, as
/// libstdc++'s `__gthread_active_p` and plugin hooks do; the feature lives
/// in a library the program gets only through another library's DT_NEEDED,
/// linked the legacy way with `--copy-dt-needed-entries` (binutils' pre-2.22
/// `--add-needed` behaviour) and `--allow-shlib-undefined`; found by the
/// round-14 dynamic-linking fuzzer, x86-64 seed 50046, reduced).
///
/// GNU ld 2.44 loads the libraries that `--copy-dt-needed-entries` copies
/// whatever `--allow-shlib-undefined` says, and their definitions answer
/// the program's weak reference: the absolute `R_X86_64_32S` takes a
/// canonical PLT entry (`.dynsym` has `feature` as a WEAK undefined with the
/// entry's address; libun gets no DT_NEEDED entry since the reference is
/// weak, and libl2 loads it at run time), so the program prints `2 5`.
/// bald answers it the same way without `--allow-shlib-undefined`, but with
/// it the copied library binds nothing for a weak reference: bald writes 0
/// for `feature` at link time and leaves it out of `.dynsym`, so the
/// program prints `2 -1` (the feature is never used). A strong reference,
/// or a PIE, is unaffected.
#[test]
fn gnu_copy_dt_needed_library_answers_weak_reference_under_allow_shlib_undefined() {
    let t = TestDir::new();
    std::fs::write(t.path("un.c"), "int feature(void) { return 5; }\n").unwrap();
    std::fs::write(t.path("l2.c"), "int l2_fn(void) { return 2; }\n").unwrap();
    std::fs::write(
        t.path("main.c"),
        "#include <stdio.h>\nextern int feature(void) __attribute__((weak));\nint l2_fn(void);\n\
         int main(void) { printf(\"%d %d\\n\", l2_fn(), feature ? feature() : -1); return 0; }\n",
    )
    .unwrap();
    let flags = ["-O2", "-fno-pic", "-no-pie", "-Wl,--copy-dt-needed-entries", "-ll2", "-Wl,--allow-shlib-undefined"];
    let (reference, (out, syms)) = reference_and_bald(&t, &flags);
    if let Some((ref_out, ref_syms)) = reference {
        assert_eq!(ref_out, "2 5", "GNU ld reference");
        assert!(ref_syms.iter().any(|s| s == "feature"), "GNU ld reference: {ref_syms:?}");
    }
    assert!(
        syms.iter().any(|s| s == "feature"),
        "bald gives the weak `feature` no canonical PLT entry from the copied DT_NEEDED library: {syms:?}"
    );
    assert_eq!(out, "2 5", "the program's weak reference to `feature` must bind to libun's definition");
}

/// Builds the archive-extraction case with `-fuse-ld=lld` and the
/// `ld.lld` found through `bdir`; returns the program's output.
fn weak_shared_reference_case(t: &TestDir, sub: &str, bdir: &str) -> String {
    let out = t.path(sub);
    std::fs::create_dir_all(&out).unwrap();
    let o = |f: &str| format!("{sub}/{f}");
    let lld = [bdir, "-fuse-ld=lld"];
    let shared = |src: &str, lib: &str, extra: &[&str]| {
        let mut args = lld.to_vec();
        let target = o(lib);
        args.extend_from_slice(&["-shared", "-fPIC", src, "-o", &target]);
        args.extend_from_slice(extra);
        gcc(t, &args);
    };
    shared("def.c", "libdef.so", &[]);
    shared("weak.c", "libweak.so", &[]);
    shared("strong.c", "libstrong.so", &["-L", sub, "-ldef", "-Wl,-rpath,$ORIGIN"]);
    let prog = o("prog");
    let mut args = lld.to_vec();
    args.extend_from_slice(&[
        "main.c",
        "-o",
        &prog,
        "-L",
        sub,
        "-lweak",
        "-lstrong",
        "libhook.a",
        "-Wl,-rpath,$ORIGIN",
        "-Wl,--allow-shlib-undefined",
    ]);
    gcc(t, &args);
    let run = output_ok(&mut Command::new(out.join("prog")), "prog");
    String::from_utf8_lossy(&run.stdout).trim().replace('\n', " ")
}

/// Severity: runtime. Input: compiler-generated (a program linked with
/// `-fuse-ld=lld` against two plugin-style shared libraries, the first
/// probing an optional `hook` with a weak reference, the second calling it
/// and getting it from its own dependency, plus a static library with a
/// default `hook`; found by the round-14 dynamic-linking fuzzer, x86-64 lld
/// seed 50258, reduced).
///
/// LLD 23 does not let a shared library's undefined reference change a
/// symbol's binding (`Symbol::resolve`: "Undefined symbols in a SharedFile
/// do not change the binding"). With `-lweak -lstrong libhook.a`, the first
/// reference to `hook` is libweak.so's weak one, libstrong.so's strong one
/// leaves it weak, and a weak undefined symbol does not extract
/// `libhook.a(hook.o)`: the member is not linked (its constructor does not
/// run) and both libraries get libdef.so's `hook` at run time, printing
/// `3 3`. bald, run as ld.lld, lets libstrong.so's strong reference make the
/// symbol strong, extracts the member and exports its `hook`, which
/// interposes libdef.so's: `member linked 2 2`. (With `-lstrong -lweak`
/// LLD extracts the member too, and bald agrees. Round 13's
/// `lld_shared_library_reference_does_not_strengthen_weak_ir_reference`
/// covers a weak reference from a bitcode program, where a native
/// program's weak reference already works; here no object references
/// `hook` at all.)
#[test]
fn lld_shared_library_strong_reference_does_not_strengthen_earlier_shared_weak_reference() {
    let t = TestDir::new();
    let files = [
        ("weak.c", "extern int hook(void) __attribute__((weak));\nint w_fn(void) { return hook ? hook() : -1; }\n"),
        ("strong.c", "int hook(void);\nint s_fn(void) { return hook(); }\n"),
        ("def.c", "int hook(void) { return 3; }\n"),
        (
            "hook.c",
            "#include <stdio.h>\nint hook(void) { return 2; }\n\
             __attribute__((constructor)) static void linked(void) { puts(\"member linked\"); }\n",
        ),
        (
            "main.c",
            "#include <stdio.h>\nint w_fn(void);\nint s_fn(void);\n\
             int main(void) { printf(\"%d %d\\n\", w_fn(), s_fn()); return 0; }\n",
        ),
    ];
    for (name, text) in files {
        std::fs::write(t.path(name), text).unwrap();
    }
    gcc(&t, &["-fPIC", "-c", "hook.c", "-o", "hook.o"]);
    output_ok(Command::new("ar").current_dir(t.dir.path()).args(["rcs", "libhook.a", "hook.o"]), "ar");
    let reference = weak_shared_reference_case(&t, "ref", &format!("-B{}/", reference_lld_dir().display()));
    assert_eq!(reference, "3 3", "LLD 23 reference");
    let dir = t.path("bald-lld");
    std::fs::create_dir_all(&dir).unwrap();
    std::os::unix::fs::symlink(bald_executable(), dir.join("ld.lld")).unwrap();
    let bald = weak_shared_reference_case(&t, "bald", &format!("-B{}/", dir.display()));
    assert_eq!(bald, "3 3", "a shared library's strong reference must not extract the member for an earlier weak one");
}
