#![cfg(target_os = "linux")]
//! Round-10 audit findings for bare-metal and embedded links (Cortex-M,
//! ARMv7-A/R, AArch64 and RISC-V `*-none-*` targets) in the ld.lld
//! personality, compared with LLD 23.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::available;
use bald_test_support_lld::{Flavor, reference_lld_path};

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
    let out = command.output().unwrap_or_else(|error| panic!("run {what}: {error}"));
    assert!(out.status.success(), "{what} failed: {}", String::from_utf8_lossy(&out.stderr));
    out
}

fn write(dir: &Path, name: &str, text: &str) -> PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, text).expect("write input");
    path
}

/// bald invoked through a symlink called `name`, which picks the personality.
fn bald_as(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_test_support_base::bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn bald_ok(dir: &Path, personality: &str, args: &[&str]) {
    run_ok(Command::new(bald_as(dir, personality)).env("BALD_CACHE", "0").current_dir(dir).args(args), personality);
}

fn lld_ok(dir: &Path, args: &[&str]) {
    run_ok(Command::new(reference_lld_path(Flavor::LdLld)).current_dir(dir).args(args), "reference ld.lld");
}

/// Compile or assemble `source` (named `name`) with clang for `target`.
fn clang(dir: &Path, target: &str, name: &str, source: &str, flags: &[&str]) -> Option<PathBuf> {
    let src = write(dir, name, source);
    let object = dir.join(format!("{name}.o"));
    let out = Command::new("clang")
        .arg(format!("--target={target}"))
        .args(flags)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(&object)
        .output()
        .expect("run clang");
    if !out.status.success() {
        eprintln!("skipping: clang cannot build for {target}: {}", String::from_utf8_lossy(&out.stderr));
        return None;
    }
    Some(object)
}

/// `p_type` of every program header of an ELF32 little-endian file.
fn elf32_phdr_types(file: &Path) -> Vec<u32> {
    let bytes = std::fs::read(file).expect("read output");
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let half = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let (phoff, phentsize, phnum) = (word(28) as usize, half(42), half(44));
    (0..phnum).map(|index| word(phoff + index * phentsize)).collect()
}

/// A copy of the ELF32 little-endian executable `from` whose entry point and
/// PT_LOAD addresses all move by `delta`: the same bytes, run `delta` above
/// where they were linked, as firmware runs from a slot other than the one it
/// was linked for.
fn elf32_moved(from: &Path, to: &Path, delta: u32) {
    let mut bytes = std::fs::read(from).expect("read output");
    let word = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let half = |bytes: &[u8], at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let entry = word(&bytes, 24) + delta;
    bytes[24..28].copy_from_slice(&entry.to_le_bytes());
    let (phoff, phentsize, phnum) = (word(&bytes, 28) as usize, half(&bytes, 42), half(&bytes, 44));
    for index in 0..phnum {
        let header = phoff + index * phentsize;
        if word(&bytes, header) == 1 {
            for field in [header + 8, header + 12] {
                let moved = word(&bytes, field) + delta;
                bytes[field..field + 4].copy_from_slice(&moved.to_le_bytes());
            }
        }
    }
    std::fs::write(to, &bytes).expect("write moved copy");
    let mut permissions = std::fs::metadata(to).expect("stat moved copy").permissions();
    std::os::unix::fs::PermissionsExt::set_mode(&mut permissions, 0o755);
    std::fs::set_permissions(to, permissions).expect("chmod moved copy");
}

/// Severity: wrong-output. Input: real-script:Cortex-M SDK script with a
/// `PHDRS` command (picolibc's `picolibc.ld` style).
///
/// When a script's `PHDRS` lists the headers, LLD 23 still appends the
/// implicit processor headers of the target: PT_ARM_EXIDX for ARM's unwind
/// table and, on RISC-V only, PT_RISCV_ATTRIBUTES (0x70000003) for the
/// SHT_RISCV_ATTRIBUTES section. bald's implicit-header pass (the F776
/// repair) matches the section type 0x70000003 without checking the machine,
/// and SHT_ARM_ATTRIBUTES has that same value, so every ARM image linked
/// with `PHDRS` gets an extra program header of type 0x70000003 (readelf:
/// `LOPROC+0x3`, an undefined type for EM_ARM) covering the non-allocated
/// `.ARM.attributes` section. LLD and GNU ld write only the declared LOADs
/// plus PT_ARM_EXIDX; bald's header table has one more entry, and
/// SIZEOF_HEADERS-based layouts move by one header. GNU mode does the same.
#[test]
fn arm_phdrs_script_gets_no_riscv_attributes_header() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let Some(object) = clang(
        dir,
        "thumbv7em-none-eabi",
        "a.c",
        "int counter = 1;\nint read_counter(void) { return counter; }\n",
        &["-O2"],
    ) else {
        return;
    };
    write(
        dir,
        "link.ld",
        "PHDRS { text PT_LOAD; data PT_LOAD; }\n\
         SECTIONS {\n\
           .text 0x10000000 : { *(.text*) } :text\n\
           .data 0x20000000 : { *(.data*) } :data\n\
         }\n",
    );
    let object = object.to_str().unwrap();
    let args = [object, "-T", "link.ld", "-e", "read_counter"];
    lld_ok(dir, &[&args[..], &["-o", "ref.elf"]].concat());
    bald_ok(dir, "ld.lld", &[&args[..], &["-o", "bald.elf"]].concat());

    const PT_LOPROC_3: u32 = 0x7000_0003;
    let reference = elf32_phdr_types(&dir.join("ref.elf"));
    assert!(!reference.contains(&PT_LOPROC_3), "LLD adds no 0x70000003 header for ARM: {reference:x?}");
    let bald = elf32_phdr_types(&dir.join("bald.elf"));
    assert_eq!(bald, reference, "bald's program headers must be the script's LOADs plus PT_ARM_EXIDX, as LLD's");
}

/// Severity: runtime. Input: compiler-generated (Cortex-M firmware that
/// runs from a slot other than its link address, linked with
/// `--pic-veneer`, as A/B-slot bootloader images and relocatable
/// application loaders do).
///
/// `--pic-veneer` asks for position-independent long-branch thunks even in
/// a position-dependent image. LLD 23 then gives Thumb-2 M-profile callers
/// `__ThumbV7PILongThunk_*` (`movw/movt r12, #offset; add r12, pc; bx r12`),
/// so a call from flash to a RAM function (or back) reaches the same
/// relative target wherever the image runs. bald accepts the flag as a no-op
/// ("bald's thunks are position-independent already"), but its M-profile
/// thunk style only becomes PIC under `-pie`/`-shared`, so it writes
/// `__Thumbv7ABSLongThunk_*` (`movw/movt r12, #absolute; bx r12`). Run 1 MiB
/// above its link address, LLD's image exits 32; bald's branches to the
/// link-time address and crashes. GNU mode ignores the flag the same way
/// (GNU ld writes PIC veneers for v6-M and v7-M there).
#[test]
fn thumb_pic_veneer_thunks_are_position_independent() {
    if !tools(&["clang", "qemu-arm-static"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let flags = ["-O2", "-fomit-frame-pointer", "-fno-unwind-tables", "-ffreestanding"];
    let Some(main) = clang(
        dir,
        "thumbv7m-none-eabi",
        "main.c",
        "__attribute__((section(\".ramfunc\"), noinline)) int ram_scale(int x) { return x * 7 + 1; }\n\
         __attribute__((noinline)) int flash_sub(int x) { return x - 3; }\n\
         __attribute__((section(\".ramfunc\"), noinline)) int ram_call(int x) { return flash_sub(x) + 2; }\n\
         extern void sys_exit(int);\n\
         __attribute__((section(\".text.start\"))) void _start(void) {\n\
           sys_exit(ram_scale(2) + ram_call(10) + 8); /* 15 + 9 + 8 */\n\
         }\n",
        &flags,
    ) else {
        return;
    };
    let Some(exit) = clang(
        dir,
        "thumbv7m-none-eabi",
        "exit.s",
        " .syntax unified\n .thumb\n .text\n .globl sys_exit\n .type sys_exit,%function\n .thumb_func\n\
         sys_exit: movs r7, #1\n svc 0\n",
        &[],
    ) else {
        return;
    };
    write(
        dir,
        "link.ld",
        "MEMORY { FLASH (rx) : ORIGIN = 0x08000000, LENGTH = 1M\n\
                  RAM (rwx) : ORIGIN = 0x20000000, LENGTH = 128K }\n\
         ENTRY(_start)\n\
         SECTIONS {\n\
           .text : { KEEP(*(.text.start)) *(.text .text.*) } > FLASH\n\
           .ramfunc : { *(.ramfunc) } > RAM\n\
           /DISCARD/ : { *(.ARM.exidx*) }\n\
         }\n",
    );
    let (main, exit) = (main.to_str().unwrap(), exit.to_str().unwrap());
    let args = [main, exit, "-T", "link.ld", "--pic-veneer"];
    lld_ok(dir, &[&args[..], &["-o", "ref.elf"]].concat());
    bald_ok(dir, "ld.lld", &[&args[..], &["-o", "bald.elf"]].concat());

    let run_moved = |image: &str| {
        let moved = dir.join(format!("{image}.moved"));
        elf32_moved(&dir.join(image), &moved, 0x10_0000);
        Command::new("qemu-arm-static").arg(&moved).output().expect("run qemu-arm").status.code()
    };
    if run_moved("ref.elf") != Some(32) {
        eprintln!("skipping: LLD's image does not run moved under qemu-arm");
        return;
    }
    assert_eq!(run_moved("bald.elf"), Some(32), "bald's --pic-veneer thunks must branch PC-relatively, as LLD's do");
}

/// Severity: rejection. Input: realistic-asm (bare-metal AArch64 start-up
/// code linked without a script, `ld.lld --image-base=ADDR -Ttext=ADDR`).
///
/// LLD 23 refuses `-Ttext` below the image base ("specify --image-base"), so
/// bare-metal builds that place their code at the load address with `-Ttext`
/// pass the same address as `--image-base`. LLD then links: the header
/// LOAD and the text LOAD both start at that address (the text mapped last
/// over the headers, which nothing reads), and the program runs (exit 42
/// under qemu-aarch64). bald refuses "the LOAD segment of ELF headers
/// [0x40000000, 0x40000158) and the one of .text [0x40000000, ...) share a
/// 0x10000-byte page". The F1890 repair (congruent offsets for a section
/// placed on the header page) covers sections above the headers; a section
/// whose address falls inside the header range, including `-Ttext` equal to
/// the image base, is still refused (ARM and RISC-V likewise).
#[test]
fn text_at_the_image_base_links_as_lld_does() {
    if !tools(&["clang", "qemu-aarch64-static"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let Some(object) = clang(
        dir,
        "aarch64-none-elf",
        "start.s",
        ".text\n.globl _start\n_start: adrp x1, val\n ldr w0, [x1, :lo12:val]\n mov x8, #93\n svc #0\n\
         .data\nval: .word 42\n",
        &[],
    ) else {
        return;
    };
    let object = object.to_str().unwrap();
    let args = [object, "--image-base=0x40000000", "-Ttext=0x40000000"];
    lld_ok(dir, &[&args[..], &["-o", "ref.elf"]].concat());
    let run = |image: &str| {
        Command::new("qemu-aarch64-static").arg(dir.join(image)).output().expect("run qemu").status.code()
    };
    if run("ref.elf") != Some(42) {
        eprintln!("skipping: LLD's image does not run under qemu-aarch64");
        return;
    }
    let out = Command::new(bald_as(dir, "ld.lld"))
        .env("BALD_CACHE", "0")
        .current_dir(dir)
        .args(args)
        .args(["-o", "bald.elf"])
        .output()
        .expect("run bald");
    assert!(out.status.success(), "bald refuses what LLD links: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(run("bald.elf"), Some(42), "the program linked at the image base must run");
}

/// `p_flags` of every PT_LOAD of an ELF64 little-endian file.
fn elf64_load_flags(file: &Path) -> Vec<u32> {
    let bytes = std::fs::read(file).expect("read output");
    let word = |at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let phoff = u64::from_le_bytes(bytes[32..40].try_into().unwrap()) as usize;
    let half = |at: usize| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap()) as usize;
    let (phentsize, phnum) = (half(54), half(56));
    (0..phnum)
        .map(|index| phoff + index * phentsize)
        .filter(|&header| word(header) == 1)
        .map(|header| word(header + 4))
        .collect()
}

/// Severity: wrong-output. Input: compiler-generated (AArch64 code built
/// with `-mexecute-only`, linked with a kernel/firmware `SECTIONS` script and
/// `--execute-only`).
///
/// LLD 23's `--execute-only` maps executable sections execute-only: with or
/// without a linker script, the text PT_LOAD has `p_flags == PF_X`. bald
/// honours the flag in its built-in layout (text LOAD `  E`), but under a
/// `SECTIONS` script it writes the text LOAD `R E`, so the code the build
/// asked to keep unreadable is mapped readable: the execute-only protection
/// is silently lost.
#[test]
fn aarch64_execute_only_text_stays_unreadable_under_a_script() {
    if !tools(&["clang"]) {
        return;
    }
    let dir = tempfile::tempdir().expect("temp dir");
    let dir = dir.path();
    let Some(object) = clang(
        dir,
        "aarch64-none-elf",
        "a.c",
        "const int tbl[4] = {1, 2, 3, 4};\nint g = 3;\n\
         int f(int i) { return tbl[i & 3] + g; }\nint _start(void) { return f(2); }\n",
        &["-O2", "-mexecute-only"],
    ) else {
        return;
    };
    write(
        dir,
        "link.ld",
        "SECTIONS {\n  . = 0x40000000;\n  .text : { *(.text*) }\n  . = ALIGN(4096);\n\
           .rodata : { *(.rodata*) }\n  .data : { *(.data*) }\n}\n",
    );
    let object = object.to_str().unwrap();
    let args = [object, "-T", "link.ld", "--execute-only", "-e", "_start"];
    lld_ok(dir, &[&args[..], &["-o", "ref.elf"]].concat());
    bald_ok(dir, "ld.lld", &[&args[..], &["-o", "bald.elf"]].concat());

    const PF_X: u32 = 1;
    let reference = elf64_load_flags(&dir.join("ref.elf"));
    assert!(reference.contains(&PF_X), "LLD maps the text execute-only: {reference:?}");
    let bald = elf64_load_flags(&dir.join("bald.elf"));
    assert_eq!(bald, reference, "bald's LOAD flags (PF_X = 1, PF_R|PF_X = 5) must match LLD's");
}
