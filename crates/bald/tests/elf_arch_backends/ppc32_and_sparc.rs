#![cfg(target_os = "linux")]
use bald_test_support_base::elf_core::output_ok;
use bald_test_support_base::elf_tools::tools_available;
use std::path::{Path, PathBuf};
use std::process::Command;

use crate::support::{bald_ok, call_labels, ppc32_gcc};
use bald_test_support_base::elf_tools::available;
use bald_test_support_cross_tools::fde_ranges;
use bald_test_support_lld::{Flavor, reference_lld};

/// `<gcc> -c` of `source`, written as `name` in `dir`.
fn compile(dir: &Path, gcc: (&str, &[&str]), name: &str, source: &str, flags: &[&str]) -> PathBuf {
    let src = dir.join(name);
    std::fs::write(&src, source).expect("write source");
    let obj = src.with_extension("o");
    output_ok(Command::new(gcc.0).args(gcc.1).args(flags).arg("-c").arg(&src).arg("-o").arg(&obj), gcc.0);
    obj
}

/// GNU ld for 32-bit PowerPC, with the secure PLT the compiler's code uses.
fn gnu_ppc32_ld() -> Option<Command> {
    if available("powerpc-linux-gnu-ld") {
        return Some(Command::new("powerpc-linux-gnu-ld"));
    }
    available("powerpc64-linux-gnu-ld").then(|| {
        let mut command = Command::new("powerpc64-linux-gnu-ld");
        command.args(["-m", "elf32ppclinux", "--secure-plt"]);
        command
    })
}

fn ppc_objdump() -> Option<&'static str> {
    ["powerpc-linux-gnu-objdump", "powerpc64-linux-gnu-objdump"].into_iter().find(|tool| available(tool))
}

/// Any `-fPIC` ppc32 library calling into another shared library: GNU ld 2.42
/// and LLD 23 both name each PLT call stub with a local `.symtab` symbol
/// (`00008000.got2.plt_pic32.lib_add`), so `objdump -d` and gdb show each call
/// as `bl <...plt_pic32.lib_add>`.
#[test]
fn ppc32_plt_call_stubs_are_labelled_with_their_own_imports() {
    let Some(gcc) = ppc32_gcc() else {
        eprintln!("skipping: no 32-bit PowerPC gcc");
        return;
    };
    let Some(objdump) = ppc_objdump() else {
        eprintln!("skipping: no PowerPC objdump");
        return;
    };
    let dir = tempfile::tempdir().expect("temp dir");
    let lib = compile(
        dir.path(),
        gcc,
        "lib.c",
        "int lib_add(int a, int b) { return a + b; }\nint lib_sub(int a, int b) { return a - b; }\n",
        &["-O2", "-fPIC"],
    );
    let user = compile(
        dir.path(),
        gcc,
        "use.c",
        "int lib_add(int, int);\nint lib_sub(int, int);\n\
         int call_add(int x) { return lib_add(x, 1) + 1; }\n\
         int call_sub(int x) { return lib_sub(x, 1) + 1; }\n",
        &["-O2", "-fPIC"],
    );
    let (lib, user) = (lib.to_str().unwrap(), user.to_str().unwrap());
    bald_ok(dir.path(), "ld", &["-m", "elf32ppclinux", "-shared", lib, "-soname", "liblib.so", "-o", "liblib.so"]);
    let expect_named = |what: &str, calls: &[(String, String)]| {
        assert_eq!(calls.len(), 2, "{what}: {calls:?}");
        for (function, label) in calls {
            let import = format!("lib_{}", &function[5..]);
            assert!(
                label.contains(&import) && !label.contains('+') && !label.contains('-'),
                "{what}: objdump labels {function}'s call stub `{label}`; GNU ld and LLD name it after \
                 {import} (`00008000.got2.plt_pic32.{import}`)"
            );
        }
    };
    if let Some(mut gnu) = gnu_ppc32_ld() {
        let reference = dir.path().join("gnu.so");
        output_ok(gnu.current_dir(dir.path()).args(["-shared", user, "liblib.so", "-o"]).arg(&reference), "GNU ld");
        expect_named("GNU ld", &call_labels(objdump, &reference));
    }
    let reference = dir.path().join("lld.so");
    output_ok(
        reference_lld(Flavor::LdLld).current_dir(dir.path()).args(["-shared", user, "liblib.so", "-o"]).arg(&reference),
        "LLD",
    );
    expect_named("LLD", &call_labels(objdump, &reference));
    for personality in ["ld", "ld.lld"] {
        let out = format!("use-{personality}.so");
        bald_ok(dir.path(), personality, &["-m", "elf32ppclinux", "-shared", user, "liblib.so", "-o", &out]);
        expect_named(&format!("bald ({personality})"), &call_labels(objdump, &dir.path().join(&out)));
    }
}

/// `(address, size)` of the first section called `name`, from `readelf -SW`.
fn section(file: &Path, name: &str) -> Option<(u64, u64)> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = output_ok(Command::new(readelf).arg("-SW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let line = line.split_once(']')?.1;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.first() != Some(&name) {
            return None;
        }
        Some((u64::from_str_radix(parts.get(2)?, 16).ok()?, u64::from_str_radix(parts.get(4)?, 16).ok()?))
    })
}

/// Address of `symbol` in `file`'s `.symtab`.
fn symbol(file: &Path, name: &str) -> Option<u64> {
    let readelf = bald_test_support_base::elf_tools::readelf();
    let out = output_ok(Command::new(readelf).arg("-sW").arg(file), readelf);
    String::from_utf8_lossy(&out.stdout).lines().find_map(|line| {
        let parts: Vec<&str> = line.split_whitespace().collect();
        (parts.len() == 8 && parts[7] == name).then(|| u64::from_str_radix(parts[1], 16).ok()).flatten()
    })
}

/// The generic path returns early for everything but x86. GNU ld defaults to
/// `--ld-generated-unwind-info`, and for a secure-PLT ppc32 library it appends
/// an FDE covering its PLT stubs and `__glink_PLTresolve`, so libgcc's
/// `_Unwind_Backtrace`, perf and gdb can step out of a PC sampled in the PLT.
/// Found comparing the `.eh_frame` of a ppc32 C library linked by GNU ld and by
/// bald (one FDE fewer).
#[test]
fn ppc32_glink_has_an_unwind_fde() {
    let Some(gcc) = ppc32_gcc() else {
        eprintln!("skipping: no 32-bit PowerPC gcc");
        return;
    };
    if !tools_available(&[bald_test_support_base::elf_tools::readelf()]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let obj = compile(
        dir.path(),
        gcc,
        "api.c",
        "int ext(int);\nint api(int x) { return ext(x) + 1; }\n",
        &["-O2", "-fPIC", "-fasynchronous-unwind-tables"],
    );
    let obj = obj.to_str().unwrap();
    let covered = |file: &Path, address: u64| {
        fde_ranges(bald_test_support_base::elf_tools::readelf(), file)
            .iter()
            .any(|&(start, end)| start <= address && address < end)
    };
    if let Some(mut gnu) = gnu_ppc32_ld() {
        let reference = dir.path().join("reference.so");
        output_ok(gnu.args(["-shared", obj, "-o"]).arg(&reference), "GNU ld");
        if let Some(resolver) = symbol(&reference, "__glink_PLTresolve") {
            assert!(covered(&reference, resolver), "GNU ld gives __glink_PLTresolve an FDE");
        }
    }
    bald_ok(dir.path(), "ld", &["-m", "elf32ppclinux", "-shared", obj, "-o", "bald.so"]);
    let output = dir.path().join("bald.so");
    let (glink, size) = section(&output, ".glink").expect("bald writes .glink");
    let uncovered: Vec<u64> = (glink..glink + size).step_by(4).filter(|&pc| !covered(&output, pc)).collect();
    assert!(
        uncovered.is_empty(),
        "GNU ld's default --ld-generated-unwind-info describes the ppc32 PLT stubs and resolver in \
         .eh_frame; bald's .glink at {glink:#x} (size {size:#x}) has no FDE for {} of its words: {:x?}",
        uncovered.len(),
        fde_ranges(bald_test_support_base::elf_tools::readelf(), &output)
    );
}

/// ppc32 addresses are 32 bits, so GNU ld checks a `R_PPC_REL16` distance
/// modulo 2^32: from 0x1000 to 0xfffff800 is -0x1800, which fits.
#[test]
fn ppc32_rel16_distance_wraps_across_the_address_space_as_gnu_ld() {
    let prefixes = ["powerpc-linux-gnu-", "powerpc64-linux-gnu-", "powerpc64le-linux-gnu-"];
    let Some(prefix) = prefixes.into_iter().find(|prefix| available(&format!("{prefix}as"))) else {
        eprintln!("skipping: no PowerPC GNU as");
        return;
    };
    if !available("llvm-objdump") {
        eprintln!("skipping: no llvm-objdump");
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    std::fs::write(dir.path().join("a.s"), ".globl _start\n.text\n_start:\n.short target-.\n").unwrap();
    let assembler = format!("{prefix}as");
    output_ok(Command::new(&assembler).current_dir(dir.path()).args(["-a32", "-mbig", "a.s", "-o", "a.o"]), &assembler);
    let args = ["-m", "elf32ppc", "a.o", "--defsym", "target=0xfffff800", "-Ttext=0x1000"];
    let text = |image: &str| {
        let dump = output_ok(
            Command::new("llvm-objdump").current_dir(dir.path()).args(["-s", "-j", ".text", image]),
            "llvm-objdump",
        );
        String::from_utf8_lossy(&dump.stdout)
            .lines()
            .last()
            .unwrap()
            .split_whitespace()
            .take(2)
            .collect::<Vec<_>>()
            .join(" ")
    };
    bald_ok(dir.path(), "ld.bfd", &[&args[..], &["-o", "bald.out"]].concat());
    assert_eq!(text("bald.out"), "1000 e800");
    let gnu = format!("{prefix}ld");
    if available(&gnu) {
        output_ok(Command::new(&gnu).current_dir(dir.path()).args(args).args(["-o", "gnu.out"]), &gnu);
        assert_eq!(text("gnu.out"), "1000 e800");
    }
}
