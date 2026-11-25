#![cfg(target_os = "linux")]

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
