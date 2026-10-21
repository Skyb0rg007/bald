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
fn gnu_bsymbolic_writes_dt_symbolic_and_lld_does_not() {
    let t = TestDir::new();
    let object = x86_64(&t, "a.s", ".globl f\nf: ret\n");
    let dynamic = |lld: bool, flags: &[&str]| {
        let flags = [&["-shared", "-Bsymbolic", "-soname", "liba.so"], flags].concat();
        success(&link(&t, lld, &[&object], &flags));
        let tags: Vec<String> = readelf_stdout(&["-dW"], &t.path("image"))
            .lines()
            .filter_map(|line| line.split_whitespace().nth(1).map(str::to_owned))
            .filter(|tag| tag.starts_with('('))
            .collect();
        tags
    };
    let has = |tags: &[String], tag: &str| tags.iter().any(|t| t == tag);
    // DT_SYMBOLIC follows DT_SONAME, as GNU ld writes it.
    let gnu = dynamic(false, &[]);
    assert_eq!(gnu[..2], ["(SONAME)", "(SYMBOLIC)"], "{gnu:?}");
    assert!(has(&gnu, "(FLAGS)"), "{gnu:?}");
    // Old-style tags only: DF_SYMBOLIC goes, DT_BIND_NOW stands alone.
    let legacy = dynamic(false, &["--disable-new-dtags", "-z", "now"]);
    assert!(
        has(&legacy, "(SYMBOLIC)") && has(&legacy, "(BIND_NOW)"),
        "{legacy:?}"
    );
    assert!(!has(&legacy, "(FLAGS)"), "{legacy:?}");
    let lld = dynamic(true, &[]);
    assert!(!has(&lld, "(SYMBOLIC)") && has(&lld, "(FLAGS)"), "{lld:?}");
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
