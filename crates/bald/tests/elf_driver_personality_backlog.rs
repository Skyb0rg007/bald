//! Where GNU ld and ld.lld part ways: `--no-warn-mismatch`, -Bsymbolic's
//! DT_SYMBOLIC, `__etext`, and the link map's IFUNC values.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, readelf_stdout};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn link(t: &TestDir, lld: bool, inputs: &[&Path], flags: &[&str]) -> Output {
    let program = if lld {
        let lld = t.path("ld.lld");
        if !lld.exists() {
            std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
        }
        lld
    } else {
        bald_executable()
    };
    Command::new(program)
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-o"])
        .arg(t.path("image"))
        .args(flags)
        .args(inputs)
        .output()
        .unwrap()
}

fn success(out: &Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn x86_64(t: &TestDir, name: &str, source: &str) -> PathBuf {
    clang_object(&t.path(name), source, &["-target", "x86_64-linux-gnu"])
}

#[test]
fn gnu_no_warn_mismatch_links_mixed_riscv_float_abis() {
    let t = TestDir::new();
    let riscv = |name: &str, source: &str, march: &str, mabi: &str| {
        let march = format!("-march={march}");
        let mabi = format!("-mabi={mabi}");
        let flags = ["-target", "riscv64-linux-gnu", &march, &mabi, "-mno-relax"];
        clang_object(&t.path(name), source, &flags)
    };
    let double = riscv("d.s", ".globl _start\n_start: ret\n", "rv64g", "lp64d");
    let soft = riscv("s.s", ".globl g\ng: ret\n", "rv64gc", "lp64");
    let inputs = [double.as_path(), soft.as_path()];
    let refused = link(&t, false, &inputs, &[]);
    assert!(!refused.status.success());
    assert!(String::from_utf8_lossy(&refused.stderr).contains("floating-point ABI"));
    // GNU ld keeps the first object's flags: the mismatched object adds
    // not even its RVC bit.
    success(&link(&t, false, &inputs, &["--no-warn-mismatch"]));
    let header = readelf_stdout(&["-h"], &t.path("image"));
    assert!(header.contains("0x4, double-float ABI"), "{header}");
    // ld.lld refuses it either way.
    assert!(
        !link(&t, true, &inputs, &["--no-warn-mismatch"])
            .status
            .success()
    );
}

#[test]
fn lld_does_not_define_etext_with_two_underscores() {
    let t = TestDir::new();
    let object = x86_64(
        &t,
        "e.s",
        ".globl _start\n_start: ret\n.data\n.quad __etext\n.quad _etext\n",
    );
    success(&link(&t, false, &[&object], &[]));
    let lld = link(&t, true, &[&object], &[]);
    assert!(!lld.status.success());
    let stderr = String::from_utf8_lossy(&lld.stderr);
    assert!(
        stderr.contains("__etext") && !stderr.contains(" _etext"),
        "{stderr}"
    );
}

#[test]
fn map_lists_an_ifunc_at_its_resolver() {
    let t = TestDir::new();
    let object = x86_64(
        &t,
        "i.s",
        r#".text
impl: mov $3, %eax
    ret
.type res, @function
res: lea impl(%rip), %rax
    ret
.globl f
.type f, @gnu_indirect_function
.set f, res
.globl _start
_start: call f
    ret
"#,
    );
    let map = t.path("image.map");
    let map_flag = format!("-Map={}", map.display());
    success(&link(&t, false, &[&object], &["-static", &map_flag]));
    let symtab = readelf_stdout(&["-sW"], &t.path("image"));
    let resolver = symtab
        .lines()
        .find(|line| line.ends_with(" res"))
        .and_then(|line| line.split_whitespace().nth(1))
        .map(|value| u64::from_str_radix(value, 16).unwrap())
        .unwrap();
    let map = std::fs::read_to_string(map).unwrap();
    let listed = map
        .lines()
        .find(|line| line.trim_end().ends_with("  f"))
        .and_then(|line| line.split_whitespace().next())
        .map(|value| u64::from_str_radix(value.trim_start_matches("0x"), 16).unwrap())
        .unwrap();
    assert_eq!(listed, resolver, "{map}");
}

#[test]
fn lld_searches_every_library_path_for_scripts() {
    let t = TestDir::new();
    let object = x86_64(&t, "s.s", ".globl _start\n_start: ret\n");
    let inc = t.path("inc");
    std::fs::create_dir(&inc).unwrap();
    std::fs::write(inc.join("lld-top.ld"), "lld_top = 0x99;\n").unwrap();
    std::fs::write(
        inc.join("lld-only-script.ld"),
        "SECTIONS { .text : { *(.text) } }\n",
    )
    .unwrap();
    let main = t.path("main.ld");
    std::fs::write(
        &main,
        "INCLUDE lld-top.ld\nSECTIONS { .text : { *(.text) } }\n",
    )
    .unwrap();
    let main = main.to_str().unwrap();
    let inc = inc.to_str().unwrap();
    // ld.lld reads every -L before the first -T: one given after the script
    // finds it and its INCLUDEs. GNU ld searches only the earlier ones.
    for script in [main, "lld-only-script.ld"] {
        success(&link(&t, true, &[&object], &["-T", script, "-L", inc]));
        assert!(
            !link(&t, false, &[&object], &["-T", script, "-L", inc])
                .status
                .success()
        );
    }
    success(&link(
        &t,
        true,
        &[&object],
        &["-T", main, &format!("--library-path={inc}")],
    ));
    let symtab = readelf_stdout(&["-sW"], &t.path("image"));
    let top = symtab.lines().find(|line| line.ends_with(" lld_top"));
    assert!(
        top.is_some_and(|line| line.contains("0000000000000099")),
        "{symtab}"
    );
}

#[test]
fn unused_lld_wrap_preserves_assignment_and_provide_names() {
    let t = TestDir::new();
    let input = x86_64(&t, "entry.s", ".globl _start\n_start: ret\n");
    for source in [
        "s0 = 42;",
        "PROVIDE(s0 = missing);",
        "SECTIONS { .text : { *(.text) s0 = .; } }",
    ] {
        std::fs::write(t.path("script.ld"), source).unwrap();
        let script = t.path("script.ld");
        success(&link(
            &t,
            true,
            &[&input],
            &["--wrap=s0", "-T", script.to_str().unwrap()],
        ));
        let table = readelf_stdout(&["-sW"], &t.path("image"));
        assert!(!table.contains("__wrap_s0"), "{table}");
        if !source.starts_with("PROVIDE") {
            assert!(
                table
                    .lines()
                    .any(|l| l.split_whitespace().last() == Some("s0")),
                "{table}"
            );
        }
    }
    success(&link(&t, true, &[&input], &["--wrap=s0", "--defsym=s0=42"]));
    let table = readelf_stdout(&["-sW"], &t.path("image"));
    assert!(
        table
            .lines()
            .any(|l| l.split_whitespace().last() == Some("s0")),
        "{table}"
    );
    assert!(!table.contains("__wrap_s0"), "{table}");
}

#[test]
fn unused_wrap_keeps_literal_wrapper_assignments() {
    let t = TestDir::new();
    let input = x86_64(&t, "entry.s", ".globl _start\n_start: ret\n");
    let script = t.path("script.ld");
    std::fs::write(&script, "__wrap_s0 = 7; s0 = 42;").unwrap();
    success(&link(
        &t,
        true,
        &[&input],
        &["--wrap=s0", "-T", script.to_str().unwrap()],
    ));
    let table = readelf_stdout(&["-sW"], &t.path("image"));
    for name in ["s0", "__wrap_s0"] {
        assert!(
            table
                .lines()
                .any(|l| l.split_whitespace().last() == Some(name)),
            "{table}"
        );
    }
}

#[test]
fn unused_wrap_provide_does_not_extract_wrapper_archive_member() {
    let t = TestDir::new();
    let input = x86_64(&t, "entry.s", ".globl _start\n_start: ret\n");
    let wrapper = x86_64(&t, "wrapper.s", ".globl __wrap_s0\n__wrap_s0: ret\n");
    let archive = t.path("wrapper.a");
    success(
        &Command::new("ar")
            .arg("crs")
            .arg(&archive)
            .arg(wrapper)
            .output()
            .unwrap(),
    );
    let script = t.path("script.ld");
    std::fs::write(&script, "PROVIDE(s0 = missing);").unwrap();
    success(&link(
        &t,
        true,
        &[&input, &archive],
        &["--wrap=s0", "-T", script.to_str().unwrap()],
    ));
    let table = readelf_stdout(&["-sW"], &t.path("image"));
    assert!(!table.contains("__wrap_s0"), "{table}");
}

#[test]
fn unused_wrap_survives_implicit_script_assignment_renumbering() {
    let t = TestDir::new();
    let input = x86_64(&t, "entry.s", ".globl _start\n_start: ret\n");
    let explicit = t.path("explicit.ld");
    let implicit = t.path("implicit.ld");
    std::fs::write(&explicit, "first = 7;").unwrap();
    std::fs::write(&implicit, "s0 = 42; __wrap_s0 = 9;").unwrap();
    success(&link(
        &t,
        true,
        &[&input, &implicit],
        &["--wrap=s0", "-T", explicit.to_str().unwrap()],
    ));
    let table = readelf_stdout(&["-sW"], &t.path("image"));
    for name in ["first", "s0", "__wrap_s0"] {
        assert!(
            table
                .lines()
                .any(|l| l.split_whitespace().last() == Some(name)),
            "{table}"
        );
    }
    success(&link(
        &t,
        true,
        &[&input, &implicit],
        &[
            "--wrap=s0",
            "--defsym=s0=first",
            "-T",
            explicit.to_str().unwrap(),
        ],
    ));
}

#[test]
fn active_wrap_preserves_command_definition_order() {
    let t = TestDir::new();
    let input = x86_64(
        &t,
        "entry.s",
        ".globl _start\n_start: ret\n.globl s0\ns0: ret\n",
    );
    for (definitions, expected) in [
        (
            ["--defsym=__wrap_s0=7", "--defsym=s0=42"],
            "000000000000002a",
        ),
        (
            ["--defsym=s0=42", "--defsym=__wrap_s0=7"],
            "0000000000000007",
        ),
    ] {
        success(&link(
            &t,
            true,
            &[&input],
            &["--wrap=s0", definitions[0], definitions[1]],
        ));
        let table = readelf_stdout(&["-sW"], &t.path("image"));
        let row = table
            .lines()
            .find(|l| l.split_whitespace().last() == Some("__wrap_s0"))
            .unwrap();
        assert!(row.contains(expected), "{table}");
    }
}

#[test]
fn unused_wrap_exports_original_names_from_shared_outputs() {
    let t = TestDir::new();
    let input = x86_64(&t, "entry.s", ".globl other\nother: ret\n");
    let script = t.path("script.ld");
    std::fs::write(&script, "s0 = 42;").unwrap();
    for definitions in [
        vec!["--defsym=s0=42"],
        vec!["--defsym=s0=other"],
        vec!["-T", script.to_str().unwrap()],
    ] {
        let mut flags = vec!["-shared", "--wrap=s0"];
        flags.extend(definitions);
        success(&link(&t, true, &[&input], &flags));
        let table = readelf_stdout(&["--dyn-syms", "-W"], &t.path("image"));
        assert!(
            table
                .lines()
                .any(|l| l.split_whitespace().last() == Some("s0")),
            "{table}"
        );
        assert!(!table.contains("__wrap_s0"), "{table}");
    }
}
