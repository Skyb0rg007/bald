#![cfg(target_os = "linux")]
//! Round-31 audit of Linux-kernel-style links (vmlinux.lds in the kernel's
//! shape, two-pass kallsyms, sorttable, relocatable arm64/riscv images,
//! modules) against GNU ld 2.44 and LLD 23.

use bald_test_support_base::bald_executable;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("{what}: {error}"));
    assert!(out.status.success(), "{what} failed:\n{}", String::from_utf8_lossy(&out.stderr));
    out
}

/// The defined symbols of `image` whose names contain `_fn`, and the
/// number of eight-byte records between `__start_mcount_loc` and
/// `__stop_mcount_loc`.
fn functions_and_mcount_records(image: &Path) -> (Vec<String>, u64) {
    let out = ok(Command::new("nm").arg(image), "nm");
    let text = String::from_utf8_lossy(&out.stdout);
    let mut functions = Vec::new();
    let (mut start, mut stop) = (None, None);
    for line in text.lines() {
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 3 {
            continue;
        }
        let value = u64::from_str_radix(fields[0], 16).unwrap();
        match fields[2] {
            "__start_mcount_loc" => start = Some(value),
            "__stop_mcount_loc" => stop = Some(value),
            name if name.contains("_fn") => functions.push(name.to_owned()),
            _ => {}
        }
    }
    functions.sort();
    let records = (stop.expect("no __stop_mcount_loc") - start.expect("no __start_mcount_loc")) / 8;
    (functions, records)
}

/// Severity: wrong-output. Input: real-script:linux-include-asm-generic-vmlinux.lds.h
/// (`MCOUNT_REC()` with `KEEP_PATCHABLE`, i.e.
/// `KEEP(*(__patchable_function_entries))` in `.init.data`), with
/// compiler-generated objects (`clang -O2 -ffunction-sections
/// -fpatchable-function-entry=2`, the kernel's
/// `CONFIG_LD_DEAD_CODE_DATA_ELIMINATION` + patchable-entry ftrace build
/// as on riscv/arm64/LoongArch, linked with `ld.lld --gc-sections`
/// under `LLVM=1`).
///
/// LLD 23's MarkLive never treats an SHF_LINK_ORDER input section as a GC
/// root, even when a `KEEP` names it: its liveness follows the section its
/// `sh_link` names. So an unreferenced `dead_fn` is collected together with
/// its `__patchable_function_entries` record (two records remain, for
/// `live_fn` and `_start`).
/// bald's ld.lld personality roots every `KEEP`-matched section, link-order
/// ones included, so each record keeps its function alive and its own
/// record: `dead_fn` stays in the image and the ftrace table lists three
/// call sites. In a kernel build every traced function survives
/// `--gc-sections`, which then removes no code at all. (GNU ld 2.44 does
/// root KEEP'd link-order sections, and bald's GNU personality matches it.)
/// Likely: crates/bald-gc-pre/src/lib.rs (`script_keep_roots` does not skip
/// SHF_LINK_ORDER sections when `sc.lld`).
#[test]
fn lld_keep_of_a_link_order_section_does_not_root_the_function_it_describes() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    std::fs::write(
        dir.join("f.c"),
        "volatile int sink;\n\
         int dead_fn(int x) { return x * 3; }\n\
         __attribute__((noinline)) int live_fn(int x) { sink = x; return x + 1; }\n\
         void _start(void) { live_fn(1); for (;;); }\n",
    )
    .unwrap();
    let compiled = Command::new("clang")
        .args(["-O2", "-ffunction-sections", "-fpatchable-function-entry=2", "-fno-pic", "-c", "f.c", "-o", "f.o"])
        .current_dir(dir)
        .output();
    if !compiled.is_ok_and(|out| out.status.success()) {
        eprintln!("skipping: clang -fpatchable-function-entry unavailable");
        return;
    }
    std::fs::write(
        dir.join("k.lds"),
        "SECTIONS {\n\
         \x20 . = 0x400000;\n\
         \x20 .text : { *(.text .text.[0-9a-zA-Z_]*) }\n\
         \x20 .init.data : {\n\
         \x20   *(.init.data .init.data.*)\n\
         \x20   . = ALIGN(8);\n\
         \x20   __start_mcount_loc = .;\n\
         \x20   KEEP(*(__mcount_loc))\n\
         \x20   KEEP(*(__patchable_function_entries))\n\
         \x20   __stop_mcount_loc = .;\n\
         \x20 }\n\
         \x20 .bss : { *(.bss .bss.*) }\n\
         }\n",
    )
    .unwrap();
    let args = ["-m", "elf_x86_64", "--gc-sections", "-T", "k.lds", "f.o", "-o"];

    let reference = dir.join("ref.out");
    ok(Command::new(reference_lld_path(Flavor::LdLld)).args(args).arg(&reference).current_dir(dir), "LLD 23");
    let expected = functions_and_mcount_records(&reference);
    assert_eq!(expected, (vec!["live_fn".to_owned()], 2), "reference changed");

    let linker = dir.join("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let image = dir.join("bald.out");
    ok(Command::new(&linker).env("BALD_CACHE", "0").args(args).arg(&image).current_dir(dir), "bald ld.lld");
    assert_eq!(
        functions_and_mcount_records(&image),
        expected,
        "bald's ld.lld --gc-sections kept a function only a KEEP'd __patchable_function_entries record references"
    );
}
