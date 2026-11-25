#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::{Flavor, reference_lld};
use std::process::{Command, Output};

fn gnu_ld() -> std::path::PathBuf {
    std::env::var_os("BALD_REFERENCE_GNU_LD").map_or_else(|| "/opt/bald-test/binutils-2.44/bin/ld".into(), Into::into)
}

fn object(t: &TestDir, name: &str, text: &str) {
    std::fs::write(t.path(name), text).unwrap();
    output_ok(
        Command::new("gcc").current_dir(t.dir.path()).args(["-O2", "-fPIC", "-c", name, "-o", &format!("{name}.o")]),
        "gcc",
    );
}

/// Runs bald under `personality` (a symlink name), or the reference linker
/// for that personality when `reference` is true, in the test directory.
fn link(t: &TestDir, personality: &str, reference: bool, args: &[&str]) -> Output {
    let mut command = if reference {
        if personality == "ld" { Command::new(gnu_ld()) } else { reference_lld(Flavor::LdLld) }
    } else {
        let path = t.path(personality);
        if !path.exists() {
            std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
        }
        Command::new(path)
    };
    command.current_dir(t.dir.path()).env("BALD_CACHE", "0").args(args).output().unwrap()
}

/// `(name, binding)` of every `.symtab` entry named `name`.
fn symtab_bindings(t: &TestDir, output: &str, name: &str) -> Vec<String> {
    let out = output_ok(Command::new("readelf").current_dir(t.dir.path()).args(["-sW", output]), "readelf");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    let mut bindings: Vec<String> = text
        .lines()
        .filter(|line| line.split_whitespace().nth(7) == Some(name))
        .filter_map(|line| line.split_whitespace().nth(4).map(str::to_owned))
        .collect();
    bindings.sort();
    bindings
}

#[test]
fn defsym_alias_is_classified_by_its_own_name_when_localizing_symtab() {
    if !gnu_ld().exists() || !have("gcc") {
        eprintln!("skipping: GNU ld 2.44 or gcc missing");
        return;
    }
    let t = TestDir::new();
    object(&t, "real.c", "int realfn(void) { return 1; }\n");
    std::fs::write(t.path("alias.map"), "V1 { global: alias_fn; local: *; };\n").unwrap();
    std::fs::write(t.path("real.map"), "V1 { global: realfn; local: *; };\n").unwrap();
    for personality in ["ld", "ld.lld"] {
        for (map, global, local) in [("alias.map", "alias_fn", "realfn"), ("real.map", "realfn", "alias_fn")] {
            let mut args = vec!["-shared", "--defsym=alias_fn=realfn", "--version-script", map, "real.c.o", "-o"];
            let reference = link(&t, personality, true, &[args.as_slice(), &["ref.so"]].concat());
            assert!(
                reference.status.success(),
                "{personality} reference: {}",
                String::from_utf8_lossy(&reference.stderr)
            );
            assert_eq!(symtab_bindings(&t, "ref.so", global), ["GLOBAL"], "{personality} reference {map}");
            assert_eq!(symtab_bindings(&t, "ref.so", local), ["LOCAL"], "{personality} reference {map}");
            args.push("bald.so");
            let ours = link(&t, personality, false, &args);
            assert!(
                ours.status.success(),
                "{personality} {map}: bald rejected or crashed on a link the reference accepts:\n{}",
                String::from_utf8_lossy(&ours.stderr)
            );
            assert_eq!(symtab_bindings(&t, "bald.so", global), ["GLOBAL"], "{personality} bald {map}");
            assert_eq!(symtab_bindings(&t, "bald.so", local), ["LOCAL"], "{personality} bald {map}");
        }
    }
    // The same cache misreads a default version a plain strong definition
    // overrides (found by fuzzing): `alpha@@V3` is a weak `.symver` alias in
    // `w.c.o`, `s.c.o` defines a strong `alpha`. LLD 23 exports
    // `alpha@@V3` (now `s.c.o`'s `alpha`); bald's ld.lld personality panics.
    object(
        &t,
        "w.c",
        "__attribute__((weak)) int alpha_v3 = 1;\n__asm__(\".symver alpha_v3,alpha@@V3\");\nint get(void) { return alpha_v3; }\n",
    );
    object(&t, "s.c", "int alpha = 50;\n");
    std::fs::write(t.path("v3.map"), "V3 { global: get; local: *; };\n").unwrap();
    let args = ["-shared", "--version-script", "v3.map", "w.c.o", "s.c.o", "-o"];
    let reference = link(&t, "ld.lld", true, &[args.as_slice(), &["ref3.so"]].concat());
    assert!(reference.status.success(), "reference: {}", String::from_utf8_lossy(&reference.stderr));
    let ours = link(&t, "ld.lld", false, &[args.as_slice(), &["bald3.so"]].concat());
    assert!(
        ours.status.success(),
        "ld.lld: bald crashed on a default version overridden by a plain definition:\n{}",
        String::from_utf8_lossy(&ours.stderr)
    );
}

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|output| output.status.success())
}

#[test]
fn lld_strong_default_version_preempts_a_weak_bitcode_definition_under_local_star() {
    if !have("clang") || !have("gcc") {
        eprintln!("skipping: clang or gcc missing");
        return;
    }
    let t = TestDir::new();
    let write = |name: &str, text: &str| std::fs::write(t.path(name), text).unwrap();
    write(
        "core.c",
        "#include <stdio.h>\n__attribute__((weak)) const char *backend_name(void) { return \"fallback\"; }\n\
         void lib_report(void) { printf(\"backend=%s\\n\", backend_name()); }\n",
    );
    write(
        "backend.c",
        "const char *backend_name_v1(void) { return \"native\"; }\n\
         __asm__(\".symver backend_name_v1,backend_name@@LIB_1.0\");\n",
    );
    write("lib.map", "LIB_1.0 { global: lib_report; local: *; };\n");
    write("main.c", "void lib_report(void);\nint main(void) { lib_report(); return 0; }\n");
    let dir = t.dir.path();
    output_ok(Command::new("clang").current_dir(dir).args(["-flto", "-O2", "-fPIC", "-c", "core.c"]), "clang");
    output_ok(Command::new("clang").current_dir(dir).args(["-O2", "-fPIC", "-c", "backend.c"]), "clang");
    output_ok(Command::new("gcc").current_dir(dir).args(["-c", "main.c"]), "gcc");
    let mut results = Vec::new();
    for (sub, reference) in [("ref", true), ("bald", false)] {
        std::fs::create_dir_all(t.path(sub)).unwrap();
        let library = format!("{sub}/libcore.so");
        let linked = link(
            &t,
            "ld.lld",
            reference,
            &["-shared", "-soname", "libcore.so", "--version-script", "lib.map", "core.o", "backend.o", "-o", &library],
        );
        assert!(linked.status.success(), "{sub}: {}", String::from_utf8_lossy(&linked.stderr));
        let program = format!("{sub}/main");
        output_ok(
            Command::new("gcc").current_dir(dir).args([
                "main.o",
                &format!("-L{sub}"),
                "-lcore",
                "-Wl,-rpath,$ORIGIN",
                "-o",
                &program,
            ]),
            "gcc",
        );
        let ran = Command::new(t.path(&program)).output().unwrap();
        results.push(String::from_utf8_lossy(&ran.stdout).into_owned());
    }
    assert_eq!(results[0], "backend=native\n", "LLD 23 binds the strong default version");
    assert_eq!(results[1], results[0], "the weak bitcode fallback must lose to backend_name@@LIB_1.0");
}

#[test]
fn lld_excluded_bitcode_weak_fallback_does_not_hide_a_winning_default_version() {
    if !have("clang") || !have("llvm-ar") {
        eprintln!("skipping: clang or llvm-ar missing");
        return;
    }
    let t = TestDir::new();
    let write = |name: &str, text: &str| std::fs::write(t.path(name), text).unwrap();
    write(
        "lib.c",
        "int hook_v4(void) { return 3; }\n__asm__(\".symver hook_v4,hook@@V4\");\n\
         int helper_init(void);\nint lib_start(void) { return helper_init(); }\n",
    );
    write("helper.c", "__attribute__((weak)) int hook(void) { return 50; }\nint helper_init(void) { return 0; }\n");
    write("lib.map", "V4 { global: lib_start; };\n");
    let dir = t.dir.path();
    output_ok(Command::new("clang").current_dir(dir).args(["-O1", "-fPIC", "-c", "lib.c"]), "clang");
    output_ok(Command::new("clang").current_dir(dir).args(["-flto", "-O1", "-fPIC", "-c", "helper.c"]), "clang");
    output_ok(Command::new("llvm-ar").current_dir(dir).args(["rc", "libhelper.a", "helper.o"]), "llvm-ar");
    let mut exports = Vec::new();
    for (output, reference) in [("ref.so", true), ("bald.so", false)] {
        let linked = link(
            &t,
            "ld.lld",
            reference,
            &["-shared", "--version-script", "lib.map", "--exclude-libs=ALL", "lib.o", "libhelper.a", "-o", output],
        );
        assert!(linked.status.success(), "{output}: {}", String::from_utf8_lossy(&linked.stderr));
        let out = output_ok(Command::new("readelf").current_dir(dir).args(["--dyn-syms", "-W", output]), "readelf");
        let text = String::from_utf8_lossy(&out.stdout).into_owned();
        let mut names: Vec<String> = text
            .lines()
            .filter(|line| line.split_whitespace().nth(6).is_some_and(|ndx| ndx != "UND" && ndx != "Ndx"))
            .filter_map(|line| line.split_whitespace().nth(7).map(str::to_owned))
            .filter(|name| name.starts_with("hook@"))
            .collect();
        names.sort();
        exports.push(names);
    }
    assert_eq!(exports[0], ["hook@@V4"], "LLD 23 exports the winning default version");
    assert_eq!(exports[1], exports[0], "the excluded bitcode member's losing weak hook must not hide hook@@V4");
}
