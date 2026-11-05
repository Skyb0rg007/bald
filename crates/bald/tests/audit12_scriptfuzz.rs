#![cfg(target_os = "linux")]
//! Round-12 differential fuzzing of embedded linker scripts on ARM, AArch64
//! and RISC-V: generated multi-region `MEMORY` scripts (code in flash, a far
//! code region, `.ramfunc`/`.data` copied down with `AT>`, `OVERLAY`, NOLOAD
//! `.bss`/`.stack`, `FILL`, `SUBALIGN`, `KEEP` of vector tables,
//! `--gc-sections`) linked from cross-gcc objects by bald and by GNU ld 2.44 /
//! LLD 23, and run as freestanding programs under qemu-user with a start-up
//! that emulates flash by mapping each LOAD at its physical address.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_core::TestDir;
use bald_test_support_lld::{Flavor, reference_lld_path};

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|out| out.status.success())
}

fn run_ok(command: &mut Command, what: &str) -> Output {
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(t: &TestDir, name: &str, text: &str) -> PathBuf {
    let path = t.path(name);
    std::fs::write(&path, text).expect("write file");
    path
}

/// A symlink to bald named `name`, which selects its personality.
fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let link = t.path(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn link(linker: &Path, args: &[&Path], what: &str) {
    run_ok(Command::new(linker).env("BALD_CACHE", "0").args(args), what);
}

/// `(p_vaddr, p_paddr)` of every PT_LOAD, as `readelf -lW` prints them.
fn loads(elf: &Path) -> Vec<(u64, u64)> {
    let out = run_ok(Command::new("readelf").arg("-lW").arg(elf), "readelf -lW");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .filter_map(|line| {
            let fields: Vec<&str> = line.split_whitespace().collect();
            if fields.first() != Some(&"LOAD") {
                return None;
            }
            let hex = |text: &str| u64::from_str_radix(text.trim_start_matches("0x"), 16).expect("hex field");
            Some((hex(fields[2]), hex(fields[3])))
        })
        .collect()
}

/// Severity: runtime. Input: compiler-generated (a Cortex-M/AArch64-style
/// firmware: code calling a `.ramfunc` function in RAM, plus a data-only
/// translation unit) with a realistic hand-written script that pads its
/// flash `.text` with a `=fill` pattern.
///
/// GNU ld writes an output section's fill only into the gaps between its
/// input sections; the long-branch stubs it adds for a call that cannot
/// reach RAM (`__ram_add_veneer`) keep their instructions. When the last
/// input section `.text` matches is empty (the data-only object's `.text`,
/// as any file without functions has), bald places the veneers after that
/// empty input and then paints the section's fill over them: the veneer is
/// all fill bytes (`d503201f` NOPs here; `00000000`/`ffffffff` with other
/// fills), so the first far call executes the fill and runs off into
/// whatever follows (SIGILL with a zero fill). Found by the round-12
/// script fuzzer (`.text : SUBALIGN(16) { ... } > FLASH =0x00000000` with the
/// vector-table object linked last); 32-bit ARM's `__ram_add_veneer` and
/// both personalities (`ld.lld`'s `__AArch64ADRPThunk_*`) are overwritten
/// the same way.
#[test]
fn gnu_section_fill_overwrites_veneers_after_empty_last_input() {
    if !have("aarch64-linux-gnu-gcc") || !have("qemu-aarch64-static") {
        eprintln!("skipping: needs aarch64-linux-gnu-gcc and qemu-aarch64-static");
        return;
    }
    let t = TestDir::new();
    let main = write(
        &t,
        "main.c",
        "__attribute__((section(\".ramfunc\"), noinline)) int ram_add(int a, int b) { return a + b; }\n\
         static long sys(long n, long a) {\n\
           register long x8 __asm__(\"x8\") = n; register long x0 __asm__(\"x0\") = a;\n\
           __asm__ volatile(\"svc 0\" : \"+r\"(x0) : \"r\"(x8) : \"memory\"); return x0;\n\
         }\n\
         void _start(void) { sys(93, ram_add(40, 2)); }\n",
    );
    let data = write(&t, "data.c", "int config_word = 7;\n");
    let mut objects = Vec::new();
    for src in [&main, &data] {
        let obj = src.with_extension("o");
        run_ok(
            Command::new("aarch64-linux-gnu-gcc")
                .args(["-O2", "-fno-pie", "-ffreestanding", "-c"])
                .arg(src)
                .arg("-o")
                .arg(&obj),
            "aarch64-linux-gnu-gcc -c",
        );
        objects.push(obj);
    }
    let script = write(
        &t,
        "firmware.ld",
        "ENTRY(_start)\n\
         MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1M\n\
                  RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64K }\n\
         SECTIONS {\n\
           .text : { *(.text*) } > FLASH =0xd503201f\n\
           .ramfunc : { *(.ramfunc) } > RAM\n\
           .data : { *(.data) } > RAM\n\
         }\n",
    );
    let out = t.path("fw.elf");
    let ld = bald_as(&t, "aarch64-linux-gnu-ld");
    link(&ld, &[Path::new("-T"), &script, &objects[0], &objects[1], Path::new("-o"), &out], "bald (GNU personality)");
    let run = Command::new("qemu-aarch64-static").arg(&out).output().expect("run qemu-aarch64-static");
    assert_eq!(
        run.status.code(),
        Some(42),
        "the call to RAM went through a veneer the section fill overwrote: {}",
        String::from_utf8_lossy(&run.stderr)
    );
}

/// Severity: wrong-output. Input: realistic-asm (the shape a clang/LLD
/// Cortex-M or RISC-V firmware gets: a 4-aligned `.ramfunc` and an 8-aligned
/// `.data`) with a realistic hand-written script copying both down from
/// flash with `> RAM AT> FLASH`.
///
/// LLD starts the load address of every section that names an `AT>` region
/// at that region's cursor (grown by the section's run-time alignment
/// padding) rounded up to the section's alignment, so `.data` loads at
/// 0x08000010. bald run as ld.lld instead keeps the address-to-load-address
/// difference of the previous section in the region (`.ramfunc`), as if
/// `.data` had no `AT>`, and loads it at 0x0800000c: `LOADADDR(.data)`,
/// the copy-down source start-up code reads, the segment's `p_paddr` and
/// the flash image `objcopy -O binary` writes all differ from LLD's, and the
/// image places 8-aligned data at a 4-aligned flash address. With
/// `.data : ALIGN(0x1000)` the difference grows to the whole page padding.
#[test]
fn lld_at_region_load_address_is_aligned_from_region_cursor() {
    if !have("aarch64-linux-gnu-as") {
        eprintln!("skipping: needs aarch64-linux-gnu-as");
        return;
    }
    let t = TestDir::new();
    let src = write(
        &t,
        "fw.s",
        "\t.text\n\t.globl _start\n_start:\n\tret\n\
         \t.section .ramfunc,\"ax\"\n\t.p2align 2\n\t.word 1, 2\n\
         \t.data\n\t.p2align 3\n\t.quad 3\n",
    );
    let obj = t.path("fw.o");
    run_ok(Command::new("aarch64-linux-gnu-as").arg(&src).arg("-o").arg(&obj), "aarch64-linux-gnu-as");
    let script = write(
        &t,
        "fw.ld",
        "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1M\n\
                  RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 64K }\n\
         SECTIONS {\n\
           .text : { *(.text*) } > FLASH\n\
           .ramfunc : { *(.ramfunc) } > RAM AT> FLASH\n\
           .data : { *(.data) } > RAM AT> FLASH\n\
         }\n",
    );
    let data_load =
        |elf: &Path| loads(elf).into_iter().find(|&(vaddr, _)| vaddr == 0x2000_0008).map(|(_, paddr)| paddr);
    let reference = reference_lld_path(Flavor::LdLld);
    if reference.exists() {
        let out = t.path("lld.elf");
        link(&reference, &[Path::new("-T"), &script, &obj, Path::new("-o"), &out], "reference ld.lld");
        assert_eq!(data_load(&out), Some(0x0800_0010), "reference LLD's .data load address");
    }
    let out = t.path("bald.elf");
    let ld = bald_as(&t, "ld.lld");
    link(&ld, &[Path::new("-T"), &script, &obj, Path::new("-o"), &out], "bald (ld.lld personality)");
    assert_eq!(
        data_load(&out),
        Some(0x0800_0010),
        "`.data ... > RAM AT> FLASH` must load at the FLASH cursor aligned to .data's alignment, as in LLD"
    );
}
