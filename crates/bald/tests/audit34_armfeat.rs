#![cfg(target_os = "linux")]
//! Round-34 audit: ARM/AArch64-specific linker features (`.ARM.exidx`
//! synthesis, CMSE veneers, BTI PLT entries) against GNU ld 2.42 and LLD 23.
//! Each test assembles its inputs with `llvm-mc` and inspects bald's output.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str, extra: &[&str]) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .args(extra)
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

fn link(dir: &Path, flavor: &str, args: &[&str], out: &Path) {
    let result =
        Command::new(driver(dir, flavor)).env("BALD_CACHE", "0").args(args).arg("-o").arg(out).output().unwrap();
    assert!(result.status.success(), "{flavor}: {}", String::from_utf8_lossy(&result.stderr));
}

/// A little-endian ELF image: its section headers and symbols.
struct Elf {
    data: Vec<u8>,
    wide: bool,
    /// (name, type, addr, offset, size)
    sections: Vec<(String, u32, u64, u64, u64)>,
    /// (name, value)
    symbols: Vec<(String, u64)>,
}

impl Elf {
    fn read(path: &Path) -> Self {
        let data = std::fs::read(path).unwrap();
        let wide = data[4] == 2;
        let u16_at = |at: usize| u64::from(u16::from_le_bytes(data[at..at + 2].try_into().unwrap()));
        let u32_at = |at: usize| u64::from(u32::from_le_bytes(data[at..at + 4].try_into().unwrap()));
        let u64_at = |at: usize| u64::from_le_bytes(data[at..at + 8].try_into().unwrap());
        let word = |at: usize| if wide { u64_at(at) } else { u32_at(at) };
        let (shoff, shentsize, shnum, shstrndx) = if wide {
            (u64_at(0x28), u16_at(0x3a), u16_at(0x3c), u16_at(0x3e))
        } else {
            (u32_at(0x20), u16_at(0x2e), u16_at(0x30), u16_at(0x32))
        };
        // (name offset, type, addr, offset, size, link, entsize)
        let raw: Vec<_> = (0..shnum)
            .map(|i| {
                let at = (shoff + i * shentsize) as usize;
                if wide {
                    (
                        u32_at(at),
                        u32_at(at + 4) as u32,
                        u64_at(at + 16),
                        u64_at(at + 24),
                        u64_at(at + 32),
                        u32_at(at + 40),
                    )
                } else {
                    (
                        u32_at(at),
                        u32_at(at + 4) as u32,
                        u32_at(at + 12),
                        u32_at(at + 16),
                        u32_at(at + 20),
                        u32_at(at + 24),
                    )
                }
            })
            .collect();
        let string = |table: usize, offset: u64| {
            let start = (raw[table].3 + offset) as usize;
            let end = start + data[start..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8_lossy(&data[start..end]).into_owned()
        };
        let sections = raw.iter().map(|s| (string(shstrndx as usize, s.0), s.1, s.2, s.3, s.4)).collect();
        let mut symbols = Vec::new();
        for s in raw.iter().filter(|s| s.1 == 2) {
            let size = if wide { 24 } else { 16 };
            for at in (s.3..s.3 + s.4).step_by(size) {
                let at = at as usize;
                let name = u32_at(at);
                let value = if wide { word(at + 8) } else { word(at + 4) };
                symbols.push((string(s.5 as usize, name), value));
            }
        }
        Self { data, wide, sections, symbols }
    }

    fn section(&self, name: &str) -> Option<&(String, u32, u64, u64, u64)> {
        self.sections.iter().find(|s| s.0 == name)
    }

    fn symbol(&self, name: &str) -> u64 {
        self.symbols.iter().find(|s| s.0 == name).unwrap_or_else(|| panic!("no symbol {name}")).1
    }

    fn word(&self, at: u64) -> u32 {
        u32::from_le_bytes(self.data[at as usize..at as usize + 4].try_into().unwrap())
    }

    /// The `.ARM.exidx` entries, as (function address, second word).
    fn exidx(&self) -> Vec<(u64, u32)> {
        assert!(!self.wide);
        let (_, _, addr, offset, size) = self.section(".ARM.exidx").expect("no .ARM.exidx").clone();
        (0..size / 8)
            .map(|i| {
                let place = addr + i * 8;
                let word = self.word(offset + i * 8);
                let delta = i64::from(((word << 1) as i32) >> 1);
                (place.wrapping_add_signed(delta) & 0xffff_ffff, self.word(offset + i * 8 + 4))
            })
            .collect()
    }

    /// The second word of the entry the EHABI search picks for `pc`: the
    /// last entry at or below it.
    fn unwind_for(&self, pc: u64) -> Option<u32> {
        let mut entries = self.exidx();
        entries.sort_by_key(|e| e.0);
        entries.iter().rfind(|e| e.0 <= pc).map(|e| e.1)
    }
}

const EXIDX_CANTUNWIND: u32 = 1;

/// Severity: wrong-output (unwind table), low.
///
/// Reference: GNU ld 2.42 `elf32_arm_fix_exidx_coverage` adds an
/// `EXIDX_CANTUNWIND` entry at the start of a text section whose first
/// `.ARM.exidx` entry does not describe offset 0 ("Add cantunwind if first
/// unwind item does not match section start"), when the entry before it is
/// not already CANTUNWIND. So code that no `.fnstart` describes at the start
/// of a section (`g` below, hand-written or `-fno-unwind-tables` code
/// followed by a described function in the same section) cannot be
/// unwound. arm-linux-gnueabihf-ld 2.42 gives `g` CANTUNWIND.
///
/// bald (GNU personality) adds CANTUNWIND only for whole sections with no
/// `.ARM.exidx`, so `g` falls under the previous section's entry: the
/// unwinder would use `f`'s `.save {r4, lr}` program for a PC in `g`.
///
/// Repro: `ld -static a.o` with `.text.a: f (.fnstart .save {r4,lr})`,
/// `.text.b: g (no .fnstart), h (.fnstart .save {r4-r6,lr})`.
/// Offending code: `crates/bald-arm-exidx/src/lib.rs` (`uncovered` /
/// `finish`: coverage is per section only).
#[test]
fn gnu_mode_undescribed_code_at_section_start_is_cantunwind() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(
        dir.path(),
        "armv7a-linux-gnueabihf",
        "a",
        r#"
 .syntax unified
 .section .text.a,"ax",%progbits
 .globl _start
 .type _start,%function
_start:
 .fnstart
 .save {r4, lr}
 push {r4, lr}
 bl g
 pop {r4, pc}
 .fnend
 .size _start, .-_start
 .section .text.b,"ax",%progbits
 .globl g
 .type g,%function
g:
 nop
 bx lr
 .size g, .-g
 .globl h
 .type h,%function
h:
 .fnstart
 .save {r4-r6, lr}
 push {r4-r6, lr}
 pop {r4-r6, pc}
 .fnend
 .size h, .-h
"#,
        &[],
    );
    let out = dir.path().join("out");
    link(dir.path(), "ld", &["-static", "--defsym", "__aeabi_unwind_cpp_pr0=0", obj.to_str().unwrap()], &out);
    let image = Elf::read(&out);
    let g = image.symbol("g");
    assert_eq!(
        image.unwind_for(g),
        Some(EXIDX_CANTUNWIND),
        "`g` (undescribed, at the start of .text.b) is unwound with another function's entry; table {:x?}",
        image.exidx()
    );
}

/// Severity: wrong-output (code bytes differ from LLD), low.
///
/// Reference: LLD 23 (and LLD 18) `AArch64BtiPac::writePlt` start a PLT
/// entry with `bti c` only when the entry can be an indirect-branch target:
/// a canonical PLT entry (address taken in a non-PIE), an IPLT entry, or one
/// reached through a thunk. Other entries get `adrp; ldr; add; br; nop;
/// nop` (or the PAC form with one `nop`). In a PIE no entry is canonical, so
/// LLD 23 emits none with `bti c`.
///
/// bald in the ld.lld personality puts `bti c` in every entry (GNU ld's
/// layout). Repro: `ld.lld -pie m.o lib.so` where `m.o` carries
/// GNU_PROPERTY_AARCH64_FEATURE_1_BTI and calls `ext1`.
/// Offending code: `crates/bald-output-plt/src/lib.rs` `write_plt_aarch64`
/// (entry `lead` is `pads` for every entry).
#[test]
fn lld_mode_bti_plt_entries_only_where_lld_puts_them() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let lib = assemble(
        dir.path(),
        "aarch64-linux-gnu",
        "lib",
        " .text\n .globl ext1, ext2\n .type ext1,%function\n .type ext2,%function\next1: ret\next2: ret\n",
        &[],
    );
    let so = dir.path().join("lib.so");
    link(dir.path(), "ld.lld", &["-shared", "-soname", "lib.so", lib.to_str().unwrap()], &so);
    let main = assemble(
        dir.path(),
        "aarch64-linux-gnu",
        "m",
        r#"
 .section .note.gnu.property,"a",@note
 .p2align 3
 .word 4, 16, 5
 .asciz "GNU"
 .word 0xc0000000, 4, 1, 0
 .text
 .globl _start
 .type _start,%function
_start:
 bti c
 bl ext1
 bl ext2
 ret
"#,
        &[],
    );
    let out = dir.path().join("out");
    link(dir.path(), "ld.lld", &["-pie", main.to_str().unwrap(), so.to_str().unwrap()], &out);
    let image = Elf::read(&out);
    let (_, _, _, offset, size) = image.section(".plt").expect("no .plt").clone();
    const BTI_C: u32 = 0xd503_245f;
    assert_eq!(image.word(offset), BTI_C, "PLT0 keeps its landing pad");
    assert_eq!(size, 32 + 2 * 24);
    for entry in 0..2 {
        let first = image.word(offset + 32 + entry * 24);
        assert_ne!(first, BTI_C, "PLT entry {entry} of a PIE starts with `bti c`; LLD 23 starts it with `adrp`");
    }
    // A non-PIE address reference makes one entry canonical; its landing
    // pad must remain even though the other direct-call entry needs none.
    let source =
        std::fs::read_to_string(dir.path().join("m.s")).unwrap() + "\n.text\nadrp x0, ext1\nadd x0, x0, :lo12:ext1\n";
    let addressed = assemble(dir.path(), "aarch64-linux-gnu", "addressed", &source, &[]);
    link(dir.path(), "ld.lld", &[addressed.to_str().unwrap(), so.to_str().unwrap()], &out);
    let image = Elf::read(&out);
    let offset = image.section(".plt").unwrap().3;
    let pads = (0..2).filter(|entry| image.word(offset + 32 + entry * 24) == BTI_C).count();
    assert_eq!(pads, 1, "only the canonical entry has a landing pad");
}

/// Severity: wrong-output (extra section, symbol values changed), low.
///
/// Reference: LLD 23 synthesizes `.gnu.sgstubs` Secure Gateway veneers
/// only under `--cmse-implib` (`ArmCmseSGSection` is created and
/// `processArmCmseSymbols` runs only then); without it `zed` keeps its own
/// address and the image has no `.gnu.sgstubs`. GNU ld always makes the
/// veneers, but that is the GNU personality.
///
/// bald in the ld.lld personality makes the veneers whenever an object
/// defines `__acle_se_` symbols, and points `zed` at its veneer.
/// Repro: `ld.lld --section-start=.gnu.sgstubs=0x20000 -Ttext=0x10000 s.o`
/// (`s.o`: `zed`/`__acle_se_zed` at one address, armv8-m.main).
/// Offending code: `crates/bald-arm-cmse/src/lib.rs` `append` (called for
/// either personality, regardless of `--cmse-implib`).
#[test]
fn lld_mode_makes_no_sg_veneers_without_cmse_implib() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(
        dir.path(),
        "thumbv8m.main-none-eabi",
        "s",
        r#"
 .syntax unified
 .arch armv8-m.main
 .thumb
 .text
 .globl zed
 .globl __acle_se_zed
 .type zed,%function
 .type __acle_se_zed,%function
 .thumb_func
zed:
__acle_se_zed:
 nop
 bxns lr
 .size zed, .-zed
 .size __acle_se_zed, .-__acle_se_zed
 .globl _start
 .type _start,%function
 .thumb_func
_start:
 bl zed
 b .
 .size _start, .-_start
"#,
        &["-mattr=+8msecext"],
    );
    let out = dir.path().join("out");
    link(
        dir.path(),
        "ld.lld",
        &["--section-start=.gnu.sgstubs=0x20000", "-Ttext=0x10000", obj.to_str().unwrap()],
        &out,
    );
    let image = Elf::read(&out);
    assert!(image.section(".gnu.sgstubs").is_none(), "ld.lld mode made SG veneers without --cmse-implib");
    assert_eq!(image.symbol("zed"), image.symbol("__acle_se_zed"), "`zed` was redirected to a veneer");
}

/// Severity: wrong-output (unwind information lost), low.
///
/// Reference: LLD 23 ICF folds `.text.u` (which `.ARM.exidx` describes,
/// `.save {r4, lr}`) and the byte-identical `.text.p` (no unwind entry);
/// the class keeps its first member, `.text.u`, raising its alignment to
/// the class maximum, so the surviving code keeps `u`'s inline unwind entry
/// and exceptions still propagate through `u` (and `p`).
///
/// bald picks the most-aligned member, `.text.p`, as the survivor, so `u`
/// now resolves to code that has no unwind entry: its PC maps to
/// EXIDX_CANTUNWIND and an exception thrown through it terminates.
/// Repro: `ld.lld --icf=all a.o` with `.text.u` (`.p2align 2`, described)
/// before `.text.p` (`.p2align 4`, undescribed), identical code.
/// Offending code: `crates/bald-icf/src/lib.rs` (leader selection by
/// `sh_addralign`, which ignores `.ARM.exidx` coverage).
#[test]
fn lld_mode_icf_keeps_the_unwind_entry_of_the_folded_class() {
    if !have("llvm-mc") {
        eprintln!("skip: llvm-mc unavailable");
        return;
    }
    let dir = tempfile::tempdir().unwrap();
    let obj = assemble(
        dir.path(),
        "armv7a-linux-gnueabihf",
        "a",
        r#"
 .syntax unified
 .section .text.start,"ax",%progbits
 .globl _start
 .type _start,%function
_start:
 .fnstart
 .cantunwind
 bl u
 bl p
 b .
 .fnend
 .size _start, .-_start
 .section .text.u,"ax",%progbits
 .p2align 2
 .globl u
 .type u,%function
u:
 .fnstart
 .save {r4, lr}
 nop
 nop
 bx lr
 .fnend
 .size u, .-u
 .section .text.p,"ax",%progbits
 .p2align 4
 .globl p
 .type p,%function
p:
 nop
 nop
 bx lr
 .size p, .-p
"#,
        &[],
    );
    let out = dir.path().join("out");
    link(
        dir.path(),
        "ld.lld",
        &["-static", "--icf=all", "--defsym", "__aeabi_unwind_cpp_pr0=0", obj.to_str().unwrap()],
        &out,
    );
    let image = Elf::read(&out);
    // `u`'s symbol may be gone with its folded section; follow `bl u`.
    let start = image.symbol("_start");
    let (_, _, text, text_offset, _) =
        image.sections.iter().find(|s| s.2 <= start && start < s.2 + s.4).expect("no section holds _start").clone();
    let bl = image.word(text_offset + start - text);
    assert_eq!(bl >> 24, 0xeb, "first instruction of _start is `bl u`");
    let u = (start + 8).wrapping_add_signed(i64::from(((bl << 8) as i32) >> 6)) & 0xffff_ffff;
    assert_eq!(u % 16, 0, "the first member must inherit the class maximum alignment");
    let unwind = image.unwind_for(u);
    assert!(
        unwind.is_some_and(|word| word & 0x8000_0000 != 0),
        "`u` lost its inline unwind entry after ICF (got {unwind:x?}); table {:x?}",
        image.exidx()
    );
}
