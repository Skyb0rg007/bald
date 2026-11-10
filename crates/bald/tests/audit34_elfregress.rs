#![cfg(target_os = "linux")]
//! Round-34 audit: regression re-fuzz of ELF linking (GNU and ld.lld
//! personalities) after the ~870-commit wave, with the saved round 25-33
//! differential fuzzers.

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

/// Severity: runtime. Input: compiler-generated (found by the round-31 weak
/// fuzzer `wfz.py`, x86_64 gnu seed 1032).
/// A `-fcommon` tentative definition `int var1;` (c.o), then a shared
/// library defining `var1 = 102` (GNU ld: "libL.so: warning: definition of
/// `var1' overriding common from c.o"), then an object with a weak
/// definition `var1 = 200`: GNU ld 2.44 lets the regular weak definition
/// replace the shared one, so the program reads 200 - and bald agrees. A
/// later object that merely declares `var1` hidden (`#pragma GCC visibility
/// push(hidden)` headers do this) changes nothing for GNU ld, which applies
/// the visibility to the definition already chosen. bald instead lets the
/// hidden reference discard the shared definition retroactively, so the
/// common becomes the definition again: the same program prints `var1=0`.
#[test]
fn gnu_later_hidden_reference_keeps_the_weak_definition_that_replaced_a_shared_override_of_a_common() {
    if !tools(&["gcc"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let files = [
        ("c.c", "int var1;\n"),
        ("lib.c", "int var1 = 102;\n"),
        ("w.c", "__attribute__((weak)) int var1 = 200;\n"),
        ("w2.c", "__attribute__((weak)) int var1 = 201;\n"),
        (
            "public.c",
            "#include <stdio.h>\nextern int var1;\nint main(void) { printf(\"var1=%d\\n\", var1); return 0; }\n",
        ),
        (
            "m.c",
            "#include <stdio.h>\nextern int var1 __attribute__((visibility(\"hidden\")));\n\
             int main(void) { printf(\"var1=%d\\n\", var1); return 0; }\n",
        ),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write source");
    }
    run_ok(
        Command::new("gcc").current_dir(dir).args(["-O1", "-fcommon", "-fPIC", "-c", "c.c", "w.c", "w2.c", "lib.c"]),
        "gcc -c",
    );
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-fPIE", "-c", "m.c", "public.c"]), "gcc -c m.c");
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    run_ok(
        Command::new("gcc")
            .current_dir(dir)
            .arg(format!("-B{}", ref_dir.display()))
            .args(["-shared", "lib.o", "-o", "libL.so"]),
        "gcc -shared",
    );
    let rpath = format!("-Wl,-rpath,{}", dir.display());
    let cases: [(&str, &[&str], &str); 7] = [
        ("late-hidden", &["c.o", "-lL", "w.o", "m.o"], "var1=200\n"),
        ("hidden-before-weak", &["c.o", "-lL", "m.o", "w.o"], "var1=200\n"),
        ("early-hidden", &["c.o", "m.o", "-lL", "w.o"], "var1=0\n"),
        ("public", &["c.o", "-lL", "w.o", "public.o"], "var1=200\n"),
        ("two-weaks", &["c.o", "-lL", "w.o", "w2.o", "m.o"], "var1=200\n"),
        ("dso-before-common", &["-lL", "c.o", "w.o", "m.o"], "var1=0\n"),
        ("dso-common-hidden-weak", &["-lL", "c.o", "m.o", "w.o"], "var1=0\n"),
    ];
    for (label, inputs, expected) in cases {
        for (side, ld_dir) in [("ref", &ref_dir), ("bald", &bald_dir)] {
            let exe = dir.join(format!("{label}-{side}.out"));
            run_ok(
                Command::new("gcc")
                    .current_dir(dir)
                    .arg(format!("-B{}", ld_dir.display()))
                    .args(["-pie", "-L."])
                    .args(inputs)
                    .arg(&rpath)
                    .arg("-o")
                    .arg(&exe),
                &format!("{label} {side} link"),
            );
            let output = run_ok(&mut Command::new(&exe), &format!("{label} {side} run"));
            assert_eq!(String::from_utf8_lossy(&output.stdout), expected, "{label} {side}");
        }
    }
}

/// Severity: runtime. Input: compiler-generated (found by re-running the
/// round-25 PROVIDE fuzzer `pfz.py`, seed 80159: x86-64 `-pie`,
/// `PROVIDE(p1 = DEFINED(p1) ? p1 : t0);`, where bald refused the link
/// "undefined symbol: t1 >>> referenced by liba0.a(a01.o)"; reduced).
/// `gcc -flto main.o o0.o defaults.ld libhook.a`: native `main.o` calls
/// `p1`; `gcc -flto` `o0.o` defines `t0`; the implicit script says
/// `PROVIDE(p1 = t0);`; `libhook.a` holds an unrelated `gcc -flto` member
/// and a native `hook.o` that defines `p1` beside a constructor.
/// GNU ld folds the positional PROVIDE when it reads the script: `t0` is
/// already defined there (by the claimed IR of `o0.o`), so the PROVIDE is
/// taken, `p1` is defined, and `hook.o` is extracted neither in the first
/// archive pass nor in the post-plugin rescan of the IR-holding archive:
/// GNU ld 2.44 prints `main` and `t0@o0`. bald extracts `hook.o` (its
/// constructor prints `ctor hook`) while `p1` still gets the PROVIDE's
/// value; when the member has an otherwise undefined reference the link is
/// refused. With a native `o0.o`, or without the IR member in the archive,
/// bald matches GNU ld; clang `-flto` (LLVMgold) also matches. This is the
/// IR-defined-operand counterpart of
/// audit20_elfrepair::gnu_provide_with_a_later_defined_value_still_lets_the_archive_member_load:
/// the operand's IR definition precedes the script, but bald appears to
/// date it from the LTO output, which arrives after the script.
/// Likely: crates/bald-elf-provide-facts / crates/bald-lto-symbols
/// (positional PROVIDE facts for the post-plugin rescan).
#[test]
fn gnu_positional_provide_with_an_ir_defined_operand_keeps_the_rescanned_member_out() {
    if !tools(&["gcc", "ar"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let files = [
        (
            "main.c",
            "#include <stdio.h>\nextern void p1(void);\n\
             int main(void) { puts(\"main\"); p1(); return 0; }\n",
        ),
        ("o0.c", "#include <stdio.h>\nvoid t0(void) { puts(\"t0@o0\"); }\n"),
        ("helper.c", "void helper(void) {}\n"),
        (
            "hook.c",
            "#include <stdio.h>\n\
             __attribute__((constructor)) static void ctor_hook(void) { puts(\"ctor hook\"); }\n\
             void p1(void) { puts(\"p1@hook\"); }\n",
        ),
        ("defaults.ld", "PROVIDE(p1 = t0);\n"),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write source");
    }
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c", "hook.c"]), "gcc -c native");
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-flto", "-c", "o0.c", "helper.c"]), "gcc -flto -c");
    run_ok(Command::new("ar").current_dir(dir).args(["rcs", "libhook.a", "helper.o", "hook.o"]), "ar");
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    let mut outputs = Vec::new();
    for (side, ld_dir) in [("ref", &ref_dir), ("bald", &bald_dir)] {
        let exe = dir.join(format!("{side}.out"));
        run_ok(
            Command::new("gcc")
                .current_dir(dir)
                .arg(format!("-B{}", ld_dir.display()))
                .args(["-O1", "-flto", "main.o", "o0.o", "-Wl,defaults.ld", "libhook.a", "-o"])
                .arg(&exe),
            &format!("{side} link"),
        );
        let run = run_ok(&mut Command::new(&exe), &format!("{side} run"));
        outputs.push(String::from_utf8_lossy(&run.stdout).into_owned());
    }
    assert_eq!(outputs[0], "main\nt0@o0\n", "GNU ld 2.44 takes the PROVIDE and leaves hook.o out");
    assert_eq!(
        outputs[1], outputs[0],
        "bald must not extract libhook.a(hook.o) for p1, which the PROVIDE already defined at its position"
    );
}

/// Severity: wrong-output. Input: compiler-generated (found by re-running
/// the round-25 PROVIDE fuzzer `pfz.py`, seed 80060: RISC-V `-pie`,
/// `PROVIDE(p2 = DEFINED(t3) ? t3 : DEFINED(t2) ? t2 : t1);`, reduced;
/// x86-64 behaves the same). `gcc main.o defaults.ld -Wl,--as-needed -ls1`
/// (Ubuntu's GCC passes `--as-needed` by default): `main.o` defines `t3`
/// and calls `p2`, `defaults.ld` is the usual override-or-default idiom
/// `PROVIDE(p2 = DEFINED(t3) ? t3 : t1);` whose fallback `t1` exists
/// nowhere, and `libs1.so` also defines `p2`.
/// GNU ld folds the PROVIDE at its script position: `p2` is referenced and
/// undefined there and `DEFINED(t3)` is true, so the untaken branch `t1` is
/// never evaluated; the script defines `p2` before `libs1.so` is opened, the
/// library satisfies nothing and `--as-needed` drops it. GNU ld 2.44 prints
/// `t3@main` and writes no `DT_NEEDED libs1.so`. bald binds `p2` to `t3` as
/// well but keeps `libs1.so` NEEDED: the program gains a runtime dependency
/// (and the library's constructors) it never uses. With a defined fallback
/// (`... ? t3 : t4`,
/// audit23_provide::gnu_defined_conditional_provide_before_an_as_needed_library_leaves_it_unneeded)
/// or `DEFINED(t3) ? t3 : 0` bald matches: that repair still requires every
/// operand of the conditional to be ready, including the branch GNU ld never
/// reads.
/// Likely: crates/bald-elf-provide-facts/src/positional.rs.
#[test]
fn gnu_defined_conditional_provide_with_an_undefined_untaken_branch_leaves_an_as_needed_library_unneeded() {
    if !tools(&["gcc", "readelf"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().expect("temp dir");
    let dir = tmp.path();
    let files = [
        (
            "main.c",
            "#include <stdio.h>\nvoid t3(void) { puts(\"t3@main\"); }\nextern void p2(void);\n\
             int main(void) { p2(); return 0; }\n",
        ),
        ("s1.c", "#include <stdio.h>\nvoid p2(void) { puts(\"p2@s1\"); }\n"),
        ("defaults.ld", "PROVIDE(p2 = DEFINED(t3) ? t3 : t1);\n"),
    ];
    for (name, text) in files {
        std::fs::write(dir.join(name), text).expect("write source");
    }
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c"]), "gcc -c main.c");
    run_ok(
        Command::new("gcc").current_dir(dir).args([
            "-fPIC",
            "-shared",
            "s1.c",
            "-o",
            "libs1.so",
            "-Wl,-soname,libs1.so",
        ]),
        "gcc libs1.so",
    );
    let ref_dir = linker_dir(dir, "ref", &reference);
    let bald_dir = linker_dir(dir, "bald", &bald_executable());
    let rpath = format!("-Wl,-rpath,{}", dir.display());
    let mut outputs = Vec::new();
    for (side, ld_dir) in [("ref", &ref_dir), ("bald", &bald_dir)] {
        let exe = dir.join(format!("{side}.out"));
        run_ok(
            Command::new("gcc")
                .current_dir(dir)
                .arg(format!("-B{}", ld_dir.display()))
                .args(["main.o", "defaults.ld", "-Wl,--as-needed", "-L.", "-ls1", "-Wl,--no-as-needed", &rpath, "-o"])
                .arg(&exe),
            &format!("{side} link"),
        );
        let run = run_ok(&mut Command::new(&exe), &format!("{side} run"));
        let dynamic = run_ok(Command::new("readelf").arg("-dW").arg(&exe), "readelf -d");
        let needed = String::from_utf8_lossy(&dynamic.stdout).contains("[libs1.so]");
        outputs.push(format!("{}libs1.so needed: {needed}", String::from_utf8_lossy(&run.stdout)));
    }
    assert_eq!(outputs[0], "t3@main\nlibs1.so needed: false", "GNU ld 2.44 folds the PROVIDE and drops libs1.so");
    assert_eq!(outputs[1], outputs[0], "the untaken DEFINED() branch must not keep the --as-needed libs1.so");
}

/// Readiness observes DEFINED at the PROVIDE's opening boundary. A prior
/// script or kept DSO can select a value that a later input has not defined
/// yet; a DSO arriving after the PROVIDE cannot affect that opening decision.
#[test]
fn gnu_positional_provide_predicates_keep_script_and_dso_chronology() {
    if !tools(&["gcc", "readelf"]) {
        return;
    }
    let Some(reference) = reference_gnu_ld() else {
        eprintln!("skipping: GNU ld 2.44 is not available");
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    for (name, source) in [
        (
            "main.c",
            "#include <stdio.h>\nextern int hook(void),trigger(void); int main(void){printf(\"value %d\\n\",hook());return trigger();}\n",
        ),
        ("trigger.c", "int trigger(void){return 0;}\n"),
        (
            "hook.c",
            "#include <stdio.h>\nint hook(void){return 99;} __attribute__((constructor)) static void init(void){puts(\"hook ctor\");}\n",
        ),
        ("late.c", "int late(void){return 7;}\n"),
        ("dso.ld", "PROVIDE(hook = DEFINED(trigger) ? late : 7);\n"),
        ("script.ld", "PROVIDE(hook = DEFINED(gate) ? late : 7);\n"),
        ("prior.ld", "gate = 1;\n"),
    ] {
        std::fs::write(dir.join(name), source).unwrap();
    }
    run_ok(Command::new("gcc").current_dir(dir).args(["-O1", "-c", "main.c", "late.c"]), "compile inputs");
    for name in ["trigger", "hook"] {
        run_ok(
            Command::new("gcc").current_dir(dir).args([
                "-fPIC",
                "-shared",
                &format!("{name}.c"),
                "-o",
                &format!("lib{name}.so"),
                &format!("-Wl,-soname,lib{name}.so"),
            ]),
            "compile DSO",
        );
    }
    let reference = linker_dir(dir, "reference", &reference);
    let bald = linker_dir(dir, "bald", &bald_executable());
    for (label, inputs, retained) in [
        ("prior-dso", vec!["-Wl,--no-as-needed", "-ltrigger", "-Wl,--as-needed", "dso.ld", "-lhook", "late.o"], true),
        ("later-dso", vec!["-Wl,--as-needed", "dso.ld", "-lhook", "late.o", "-Wl,--no-as-needed", "-ltrigger"], false),
        (
            "prior-script",
            vec!["-Wl,--no-as-needed", "-ltrigger", "prior.ld", "-Wl,--as-needed", "script.ld", "-lhook", "late.o"],
            true,
        ),
    ] {
        for (side, linker) in [("GNU", &reference), ("bald", &bald)] {
            let exe = dir.join(format!("{label}-{side}.out"));
            run_ok(
                Command::new("gcc")
                    .current_dir(dir)
                    .arg(format!("-B{}", linker.display()))
                    .args(["-no-pie", "main.o", "-L."])
                    .args(&inputs)
                    .arg(format!("-Wl,-rpath,{}", dir.display()))
                    .arg("-o")
                    .arg(&exe),
                &format!("{label} {side} link"),
            );
            let output = run_ok(&mut Command::new(&exe), "run");
            let want = if retained { "hook ctor\nvalue 7\n" } else { "value 7\n" };
            assert_eq!(String::from_utf8_lossy(&output.stdout), want, "{label} {side}");
            let dynamic = run_ok(Command::new("readelf").arg("-dW").arg(&exe), "dynamic tags");
            assert_eq!(String::from_utf8_lossy(&dynamic.stdout).contains("[libhook.so]"), retained, "{label} {side}");
        }
    }
}
