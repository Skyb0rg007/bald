#![cfg(target_os = "linux")]
//! Round-29 audit of the GC, ICF/ordering and code-fill repairs (3cafbcbbc
//! call-graph/symbol ordering through ICF survivors, f4dd21fa4 ungrouped
//! LSDA roots in the LLD GC personality, f72af3b10 code-fill contributions)
//! against LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use std::path::PathBuf;
use std::process::Command;

fn have(tool: &str, args: &[&str]) -> bool {
    let found = Command::new(tool).args(args).output().is_ok_and(|output| output.status.success());
    if !found {
        eprintln!("skipping: {tool} missing");
    }
    found
}

/// bald run as `ld.lld`.
fn bald_lld(t: &TestDir) -> PathBuf {
    let path = t.path("ld.lld");
    if !path.exists() {
        std::os::unix::fs::symlink(bald_executable(), &path).unwrap();
    }
    path
}

fn compile(t: &TestDir, compiler: &[&str], name: &str, source: &str, object: &str) {
    std::fs::write(t.path(name), source).unwrap();
    output_ok(
        Command::new(compiler[0]).current_dir(t.dir.path()).args(&compiler[1..]).args(["-c", name, "-o", object]),
        "compile",
    );
}

/// Severity: wrong-output. Input: compiler-generated (clang -O2
/// -ffunction-sections, two C files) with a real-script style
/// `.text : { *(.text.*) }` (the shape of the Linux kernel's `vmlinux.lds`,
/// which kernel Propeller/AutoFDO builds link with ld.lld and
/// `--symbol-ordering-file`).
///
/// LLD sorts every input-section description of a SECTIONS script by the
/// order file (`sortISDBySectionOrder`): the listed sections of all files
/// go first, in file order, then the rest. Bald's ld.lld personality sorts
/// the description file by file, so a listed function of a later object
/// stays behind every section of the earlier ones: with order `tc tb` it
/// lays out `tb ta tc` where LLD 23 lays out `tc tb ta` (without a script
/// both give `tc tb ta`).
#[test]
fn lld_script_symbol_order_moves_sections_across_input_files() {
    if !have("clang", &["--version"]) {
        return;
    }
    let t = TestDir::new();
    let cc = ["clang", "-O2", "-ffunction-sections", "-fno-asynchronous-unwind-tables"];
    compile(&t, &cc, "ab.c", "int tb(void) { return 2; }\nint ta(void) { return 1; }\n", "ab.o");
    compile(&t, &cc, "c.c", "int tc(void) { return 3; }\n", "c.o");
    std::fs::write(t.path("order.txt"), "tc\ntb\n").unwrap();
    std::fs::write(t.path("t.ld"), "SECTIONS { . = 0x10000; .text : { *(.text.*) } }\n").unwrap();
    output_ok(
        Command::new(bald_lld(&t)).current_dir(t.dir.path()).env("BALD_CACHE", "0").args([
            "-T",
            "t.ld",
            "--symbol-ordering-file=order.txt",
            "-e",
            "ta",
            "ab.o",
            "c.o",
            "-o",
            "out",
        ]),
        "bald link",
    );
    let nm = output_ok(Command::new("nm").current_dir(t.dir.path()).args(["-n", "out"]), "nm");
    let order: Vec<String> = String::from_utf8_lossy(&nm.stdout)
        .lines()
        .filter_map(|line| line.split_whitespace().nth(2).map(str::to_owned))
        .filter(|name| name.starts_with('t'))
        .collect();
    assert_eq!(order, ["tc", "tb", "ta"], "LLD 23 places the listed sections of every file first");
}

/// Severity: rejection. Input: compiler-generated (riscv64-linux-gnu-gcc
/// or clang --target=riscv64-linux-gnu, -O2 -ffunction-sections; an
/// optional feature whose backend this link does not provide, dropped by
/// `--gc-sections`).
///
/// LLD scans every FDE's relocations when it roots `.eh_frame`, but keeps
/// only the LSDA-like targets: a target in an executable section, a section
/// group or an SHF_LINK_ORDER section is ignored (MarkLive `resolveReloc`
/// with `fromFDE`). Repair f4dd21fa4 roots every FDE relocation target
/// after the first that is neither grouped nor link-order, without the
/// executable check. RISC-V FDEs carry R_RISCV_ADD32/SUB32 pairs for the
/// address range (and SET6/SUB6 for advance_loc) against the function's
/// own text section, so every function with unwind info becomes a GC root:
/// the unused function survives and its undefined reference fails the link
/// ("undefined symbol: missing_backend"), where LLD 23 links.
#[test]
fn lld_riscv_gc_does_not_root_functions_through_their_fde_range_relocations() {
    let compiler: &[&str] = if have("riscv64-linux-gnu-gcc", &["--version"]) {
        &["riscv64-linux-gnu-gcc"]
    } else if have("clang", &["--version"]) {
        &["clang", "--target=riscv64-linux-gnu"]
    } else {
        return;
    };
    let t = TestDir::new();
    let mut cc = compiler.to_vec();
    cc.extend(["-O2", "-ffunction-sections", "-fasynchronous-unwind-tables"]);
    compile(
        &t,
        &cc,
        "b.c",
        "int missing_backend(int);\n\
         int optional_feature(int x) { return missing_backend(x) + 1; }\n\
         int main(void) { return 0; }\n",
        "b.o",
    );
    let out = Command::new(bald_lld(&t))
        .current_dir(t.dir.path())
        .env("BALD_CACHE", "0")
        .args(["--gc-sections", "-e", "main", "b.o", "-o", "out"])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "LLD 23 collects optional_feature and links: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let nm = output_ok(Command::new("nm").current_dir(t.dir.path()).arg("out"), "nm");
    assert!(!String::from_utf8_lossy(&nm.stdout).contains("optional_feature"), "optional_feature must be collected");
}
