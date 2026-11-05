//! Round-13 audit: version scripts and symbol versioning, from differential fuzzing.
#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_lld::{Flavor, reference_lld};
use std::path::Path;
use std::process::{Command, Output};

const GNU_LD: &str = "/opt/bald-test/binutils-2.44/bin/ld";

fn object(t: &TestDir, name: &str, text: &str) {
    std::fs::write(t.path(name), text).unwrap();
    output_ok(
        Command::new("gcc").current_dir(t.dir.path()).args(["-fPIC", "-c", name, "-o", &format!("{name}.o")]),
        "gcc",
    );
}

/// Runs bald under `personality` (a symlink name), or the reference when
/// `reference` is true, from the test directory.
fn link(t: &TestDir, personality: &str, reference: bool, args: &[&str]) -> Output {
    let mut command = if reference {
        if personality == "ld" { Command::new(GNU_LD) } else { reference_lld(Flavor::LdLld) }
    } else {
        let path = t.path(personality);
        if !path.exists() {
            std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
        }
        Command::new(path)
    };
    command.current_dir(t.dir.path()).env("BALD_CACHE", "0").args(args).output().unwrap()
}

/// `readelf -V` lines of the version definition section.
fn verdef_lines(t: &TestDir, output: &str) -> Vec<String> {
    let out = output_ok(Command::new("readelf").current_dir(t.dir.path()).args(["-V", "-W", output]), "readelf");
    let text = String::from_utf8_lossy(&out.stdout).into_owned();
    text.lines().filter(|l| l.contains("Flags:") && l.contains("Name:")).map(str::to_owned).collect()
}

/// Severity: wrong-output. Input: realistic version script (a library that
/// declares its next release's node ahead of time as an empty placeholder,
/// `LIBFOO_1.1 { } LIBFOO_1.0;`); found by differential version-script fuzzing.
/// GNU ld sets `VER_FLG_WEAK` in the `Verdef` of every version node that
/// has no `global:` and no `local:` patterns and that no `.symver` names
/// (bfd `bfd_elf_size_dynamic_sections`: `globals.list == NULL &&
/// locals.list == NULL && !used`); GNU ld 2.44 writes `Flags: WEAK` for
/// `LIBFOO_1.1`. bald writes flags 0 for it, so `.gnu.version_d` differs
/// from GNU ld's (readelf/eu-readelf and ABI dumpers that record verdef
/// flags see a different version table). A node a `.symver` names, or one
/// with only `local: *;`, stays non-weak, as bald already does.
#[test]
fn gnu_empty_version_node_is_marked_ver_flg_weak() {
    let t = TestDir::new();
    object(
        &t,
        "foo.c",
        "int foo_open(void) { return 1; }\nint foo_close(void) { return 2; }\n\
         int foo_next_impl(void) { return 3; }\n__asm__(\".symver foo_next_impl, foo_next@@LIBFOO_1.3\");\n",
    );
    std::fs::write(
        t.path("foo.map"),
        "LIBFOO_1.0 {\n  global:\n    foo_open;\n    foo_close;\n  local:\n    *;\n};\n\
         LIBFOO_1.1 {\n} LIBFOO_1.0;\n\
         LIBFOO_1.2 {\n  local:\n    *;\n} LIBFOO_1.1;\n\
         LIBFOO_1.3 {\n} LIBFOO_1.2;\n",
    )
    .unwrap();
    let args = ["-shared", "-soname", "libfoo.so.1", "--version-script", "foo.map", "foo.c.o", "-o"];
    let flags = |lines: &[String], node: &str| {
        let line = lines.iter().find(|l| l.ends_with(&format!("Name: {node}"))).unwrap_or_else(|| panic!("{lines:?}"));
        line.contains("Flags: WEAK")
    };
    if Path::new(GNU_LD).exists() {
        let out = link(&t, "ld", true, &[&args[..], &["ref.so"]].concat());
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        let lines = verdef_lines(&t, "ref.so");
        assert!(
            flags(&lines, "LIBFOO_1.1") && !flags(&lines, "LIBFOO_1.2") && !flags(&lines, "LIBFOO_1.3"),
            "{lines:?}"
        );
    }
    let out = link(&t, "ld", false, &[&args[..], &["bald.so"]].concat());
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let lines = verdef_lines(&t, "bald.so");
    assert!(!flags(&lines, "LIBFOO_1.2") && !flags(&lines, "LIBFOO_1.3"), "{lines:?}");
    assert!(flags(&lines, "LIBFOO_1.1"), "empty, unused LIBFOO_1.1 must carry VER_FLG_WEAK as in GNU ld: {lines:?}");
}

/// Severity: wrong-output. Input: compiler-generated (`.symver` from C) with
/// a realistic version script; found by differential version-script fuzzing.
/// A library makes `api` a new default version (`.symver api_v2,
/// api@@LIB_2`) but its map still lists `api` under `LIB_1`, where no
/// `api@LIB_1` exists. With `--no-undefined-version`, GNU ld 2.44 refuses
/// the link (`api: undefined version: LIB_1`) whatever the other nodes say.
/// bald reports it when `LIB_2` has no `local:` patterns, but accepts the
/// link once `LIB_2` contains `local: *;`, so the check the user asked for
/// silently passes and the stale `LIB_1` entry ships.
#[test]
fn gnu_no_undefined_version_ignores_local_star_in_the_symver_node() {
    let t = TestDir::new();
    object(
        &t,
        "api.c",
        "int api_v2(void) { return 2; }\n__asm__(\".symver api_v2, api@@LIB_2\");\nint other(void) { return 3; }\n",
    );
    std::fs::write(
        t.path("lib.map"),
        "LIB_1 {\n  global:\n    api;\n};\nLIB_2 {\n  global:\n    other;\n  local:\n    *;\n} LIB_1;\n",
    )
    .unwrap();
    let args = ["-shared", "--no-undefined-version", "--version-script", "lib.map", "api.c.o", "-o"];
    if Path::new(GNU_LD).exists() {
        let out = link(&t, "ld", true, &[&args[..], &["ref.so"]].concat());
        assert!(!out.status.success(), "GNU ld 2.44 refuses the stale LIB_1 entry");
    }
    let out = link(&t, "ld", false, &[&args[..], &["bald.so"]].concat());
    assert!(
        !out.status.success(),
        "bald must report `api` listed under LIB_1 with only api@@LIB_2 defined (--no-undefined-version)"
    );
}

#[test]
fn hidden_symver_validation_and_weak_flags_do_not_depend_on_export_visibility() {
    let t = TestDir::new();
    std::fs::write(t.path("hidden.map"), "EMPTY {}; USED {} EMPTY;\n").unwrap();
    for (case, version, mapped, default, valid) in [
        ("declared", Some("USED"), true, false, true),
        ("missing-script", Some("MISSING"), true, false, false),
        ("missing-noscript", Some("MISSING"), false, false, false),
        ("plain-script", None, true, false, true),
        ("plain", None, false, false, true),
        ("default-used", Some("libhidden.so"), false, true, false),
        ("default-missing", Some("MISSING"), false, true, false),
        ("default-plain", None, false, true, true),
        ("default-script", Some("USED"), true, true, true),
    ] {
        let mut source = "__attribute__((visibility(\"hidden\"))) int impl(void) { return 1; }\n".to_string();
        if let Some(version) = version {
            source.push_str(&format!("__asm__(\".symver impl, api@@{version}\");\n"));
        }
        let name = format!("{case}.c");
        object(&t, &name, &source);
        let object = format!("{name}.o");
        for personality in ["ld", "ld.lld"] {
            for reference in [false, true] {
                if reference && personality == "ld" && !Path::new(GNU_LD).exists() {
                    continue;
                }
                let output = format!("{case}-{personality}-{reference}.so");
                let mut args = vec!["-shared", "-soname", "libhidden.so", &object, "-o", &output];
                if mapped {
                    args.extend(["--version-script", "hidden.map"]);
                }
                if default {
                    args.push("--default-symver");
                }
                let result = link(&t, personality, reference, &args);
                // LLD rejects --default-symver; GNU's automatic node does
                // not replace an explicit script declaration for .symver.
                let success = valid && !(default && personality == "ld.lld");
                assert_eq!(
                    result.status.success(),
                    success,
                    "{case}/{personality}/{reference}: {}",
                    String::from_utf8_lossy(&result.stderr)
                );
                if !success {
                    continue;
                }
                let lines = verdef_lines(&t, &output);
                let weak = |name: &str| {
                    lines
                        .iter()
                        .rev()
                        .find(|line| line.ends_with(&format!("Name: {name}")))
                        .unwrap()
                        .contains("Flags: WEAK")
                };
                if mapped {
                    assert_eq!(weak("EMPTY"), personality == "ld", "{lines:?}");
                    assert_eq!(weak("USED"), personality == "ld" && version.is_none(), "{lines:?}");
                }
                if default {
                    assert_eq!(lines.iter().filter(|line| line.ends_with("Name: libhidden.so")).count(), 2);
                    assert!(!weak("libhidden.so"), "{lines:?}");
                }
                let symbols = output_ok(
                    Command::new("readelf").current_dir(t.dir.path()).args(["--dyn-syms", "-W", &output]),
                    "readelf dynsym",
                );
                let symbols = String::from_utf8_lossy(&symbols.stdout);
                assert!(
                    !symbols.lines().any(|line| line
                        .split_whitespace()
                        .last()
                        .is_some_and(|name| name.starts_with("api") || name == "impl")),
                    "hidden symbols must not become exports: {symbols}"
                );
            }
        }
    }
}
