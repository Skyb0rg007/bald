#![cfg(target_os = "linux")]
//! Round-34 audit (round 15, strict criteria) of `INSERT` fragments, third
//! pass (INSERTRUN3): the RELRO end of every GNU ld 2.44 back end's built-in
//! script (lazy and `-z now`, static, non-PIE, PIE and shared) against
//! bald's for a writable section `INSERT`ed BEFORE/AFTER every data-segment
//! statement; acceptance of every statement as an anchor; and fragments with
//! `(NOLOAD)`, `(READONLY)`, `(TYPE = ...)`, `ONLY_IF_RO`/`ONLY_IF_RW`,
//! `__start_`/`__stop_` redefinitions, `:phdr` without `PHDRS`, combined with
//! `--section-start`, `-Ttext`/`-Tdata`/`-Tbss`, `--image-base` and
//! `-z max-page-size=65536`. Each bald personality is compared with its own
//! reference (GNU ld 2.44, LLD 23.1.1).

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::Command;

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-insertrun3-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// A directory holding `ld` (GNU personality) and `ld.lld` symlinks to bald.
fn bald_bin(dir: &Path) -> PathBuf {
    let bin = dir.join("bin");
    std::fs::create_dir_all(&bin).unwrap();
    for name in ["ld", "ld.lld"] {
        let link = bin.join(name);
        if !link.exists() {
            std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
        }
    }
    bin
}

/// True when every tool runs; otherwise prints why the test is skipped.
fn have(tools: &[&str]) -> bool {
    for tool in tools {
        if !Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success()) {
            eprintln!("skipping: {tool} is not available");
            return false;
        }
    }
    true
}

fn llvm_mc(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
    let src = dir.join(format!("{name}.s"));
    std::fs::write(&src, source).unwrap();
    let obj = dir.join(format!("{name}.o"));
    let out = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", triple])
        .arg(&src)
        .arg("-o")
        .arg(&obj)
        .output()
        .unwrap();
    assert!(out.status.success(), "llvm-mc: {}", String::from_utf8_lossy(&out.stderr));
    obj
}

/// Links with bald run under the personality `name` (`ld` or `ld.lld`).
fn link(dir: &Path, name: &str, out: &str, args: &[&str]) -> Result<PathBuf, String> {
    let exe = dir.join(out);
    let result = Command::new(bald_bin(dir).join(name))
        .current_dir(dir)
        .env("BALD_CACHE", "0")
        .args(args)
        .arg("-o")
        .arg(&exe)
        .output()
        .unwrap();
    if result.status.success() { Ok(exe) } else { Err(String::from_utf8_lossy(&result.stderr).into_owned()) }
}

fn readelf(image: &Path, flag: &str) -> String {
    let out = Command::new("readelf").arg(flag).arg(image).output().unwrap();
    String::from_utf8_lossy(&out.stdout).into_owned()
}

fn hex(s: &str) -> u64 {
    u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

/// `Some(description)` when the writable section `name` lies in the pages
/// the loader makes read-only for PT_GNU_RELRO ([align_down(p_vaddr),
/// align_down(p_vaddr + p_memsz)), as glibc's `_dl_protect_relro` rounds)
/// for any of the page sizes `pages`.
fn protected(image: &Path, name: &str, pages: &[u64]) -> Option<String> {
    let segments = readelf(image, "-lW");
    let relro: Vec<String> = segments
        .lines()
        .find(|l| l.trim_start().starts_with("GNU_RELRO"))?
        .split_whitespace()
        .map(str::to_owned)
        .collect();
    let (start, end) = (hex(&relro[2]), hex(&relro[2]) + hex(&relro[5]));
    let (addr, size) = readelf(image, "-SW")
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            let at = f.iter().position(|x| *x == name)?;
            Some((hex(f[at + 2]), hex(f[at + 4])))
        })
        .unwrap_or_else(|| panic!("{name} missing from {}", image.display()));
    pages.iter().find_map(|page| {
        let (lo, hi) = (start & !(page - 1), end & !(page - 1));
        (addr < hi && addr + size > lo).then(|| {
            format!(
                "{name} [{addr:#x}, {:#x}) is inside the protected RELRO pages [{lo:#x}, {hi:#x}) for {page:#x}-byte pages (PT_GNU_RELRO {start:#x}..{end:#x})",
                addr + size
            )
        })
    })
}

const WTAB: &str = "SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT ";

/// Severity: crash (category A: a store into an `INSERT`ed writable section
/// faults once the loader applies RELRO).
///
/// Reference rule: GNU ld 2.44's SuperH scripts (`shlelf_linux`,
/// `shelf_linux`; lazy and `-z now`, every output kind) end RELRO right
/// after `.dynamic` and place `.got` (holding `.got.plt`) after `.data` and
/// `.data1`: `.dynamic ... . = DATA_SEGMENT_RELRO_END (0, .); .data ...
/// .data1 ... .note.ABI-tag ... .got : { *(.got.plt) *(.igot.plt) *(.got)
/// *(.igot) }`. So `SECTIONS { .w : { KEEP(*(.wtab)) } } INSERT AFTER .got;`
/// (or `BEFORE .got`) puts `.w` after `.data`, outside PT_GNU_RELRO, and a
/// program may write into it.
///
/// Repro: bald as `ld` (any of `-static`, `-pie`, `-shared`, non-PIE; lazy
/// or `-z now`) places `.w` between `.data.rel.ro`/`.dynamic` and `.data`
/// and ends PT_GNU_RELRO after it (here `.w` at 0x41fff0, RELRO
/// 0x41ffec..0x420000 for `-static`), so glibc's RELRO `mprotect` makes `.w`
/// read-only and the first store into it segfaults. GNU ld 2.44 puts `.w` at
/// 0x420004, after `.data`, and RELRO ends at 0x420000. The SuperH object is
/// an i386 assembler object (no relocations) with `e_machine` set to EM_SH
/// and `e_flags` to EF_SH4, which both linkers accept as SH-4 input; the
/// test checks the loader-visible ranges.
///
/// Offender: GNU-mode INSERT RELRO end
/// (`crates/bald-layout-builtin-segments/src/lib.rs` `insert_relro`), which
/// ranks `.got` before `.data` for every target; SuperH's script has `.got`
/// after `.data`, past the RELRO end.
#[test]
fn a34_insertrun3_01_gnu_sh4_insert_at_got_stays_writable() {
    if !have(&["llvm-mc", "readelf"]) {
        return;
    }
    let dir = scratch("01");
    let i386 = llvm_mc(
        &dir,
        "i386-linux-gnu",
        "w",
        ".text\n.globl _start\n_start: .long 0\n.section .data.rel.ro,\"aw\"\n.long 1\n\
         .section .wtab,\"aw\"\n.globl wtab\nwtab: .long 1, 2, 3, 4\n.data\n.long 5\n",
    );
    let mut bytes = std::fs::read(&i386).unwrap();
    bytes[18..20].copy_from_slice(&42u16.to_le_bytes()); // EM_SH
    bytes[36..40].copy_from_slice(&9u32.to_le_bytes()); // EF_SH4
    std::fs::write(dir.join("sh4.o"), bytes).unwrap();
    std::fs::write(dir.join("after.ld"), format!("{WTAB}AFTER .got;\n")).unwrap();
    std::fs::write(dir.join("before.ld"), format!("{WTAB}BEFORE .got;\n")).unwrap();
    let mut bad = Vec::new();
    for script in ["after.ld", "before.ld"] {
        for mode in [&["-static"][..], &["-pie"], &["-static", "-z", "now"], &["-shared"]] {
            let args: Vec<&str> =
                ["-m", "shlelf_linux", "sh4.o"].into_iter().chain(mode.iter().copied()).chain(["-T", script]).collect();
            let image = link(&dir, "ld", "sh4.out", &args).unwrap();
            if let Some(why) = protected(&image, ".w", &[0x1000]) {
                bad.push(format!("{args:?}: {why}"));
            }
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Severity: crash (category A: a store into an `INSERT`ed writable section
/// faults once the loader applies RELRO).
///
/// Reference rule: GNU ld 2.44's 64-bit PowerPC scripts (`elf64lppc`,
/// `elf64ppc`; ELFv2 little- and big-endian and ELFv1) end RELRO right
/// after `.got`, followed by `.toc`, `.sdata`, `.tocbss`, `.sbss`, then (lazy
/// binding) `.plt`, `.iplt` and `.data`. So `INSERT BEFORE .plt` (lazy) and
/// `INSERT BEFORE/AFTER .tocbss` (lazy and `-z now`) put a section after the
/// RELRO end: GNU places `.w` at 0x20000 / 0x10020000, past PT_GNU_RELRO, and
/// a program may write into it.
///
/// Repro: bald as `ld`: (1) `-pie` against a shared library with one PLT
/// call, `INSERT BEFORE .plt;` gives `.w` at 0x1fff0 between `.got` and
/// `.plt` and ends PT_GNU_RELRO at 0x20000 after it (bald ranks ppc64's
/// writable `.plt` as `.got.plt`, whose BEFORE side is RELRO in the x86
/// scripts); (2) `-static`, `INSERT AFTER .tocbss;` (or BEFORE) puts `.w` at
/// 0x10010000, the first data-segment address, ahead of `.data.rel.ro`, on
/// the page PT_GNU_RELRO starts in (0x10010010). In both glibc's RELRO
/// `mprotect` covers `.w` (4 KiB and 64 KiB pages) and the first store into
/// it segfaults. Also non-PIE, `-shared`, and on ELFv1 and big-endian ELFv2.
/// The test checks the loader-visible ranges on assembler-only programs.
///
/// Offender: GNU-mode INSERT RELRO end and anchor ranks for ppc64
/// (`crates/bald-layout-builtin-segments/src/lib.rs` `insert_relro`,
/// `crates/bald-gnu-default-order/src/lib.rs` `default_order`: `.plt` as
/// `.got.plt`, `.tocbss` not in the statement list).
#[test]
fn a34_insertrun3_02_gnu_ppc64_insert_after_relro_end_stays_writable() {
    if !have(&["llvm-mc", "readelf"]) {
        return;
    }
    let dir = scratch("02");
    let triple = "powerpc64le-linux-gnu";
    let lib = llvm_mc(&dir, triple, "lib", ".abiversion 2\n.text\n.globl f\n.type f,@function\nf: blr\n");
    link(&dir, "ld", "libf.so", &["-shared", lib.to_str().unwrap(), "-soname", "libf.so"]).unwrap();
    let data = "\n.section .data.rel.ro,\"aw\"\n.quad 1\n.section .wtab,\"aw\"\n.globl wtab\nwtab: .quad 1, 2\n.data\n.quad 5\n";
    let call = llvm_mc(
        &dir,
        triple,
        "call",
        &format!(".abiversion 2\n.text\n.globl _start\n_start:\n bl f\n nop\n blr{data}"),
    );
    let plain = llvm_mc(&dir, triple, "plain", &format!(".abiversion 2\n.text\n.globl _start\n_start:\n blr{data}"));
    std::fs::write(dir.join("plt.ld"), format!("{WTAB}BEFORE .plt;\n")).unwrap();
    std::fs::write(dir.join("tocbss.ld"), format!("{WTAB}AFTER .tocbss;\n")).unwrap();
    let (call, plain) = (call.to_str().unwrap(), plain.to_str().unwrap());
    let cases: [&[&str]; 4] = [
        &["-pie", call, "libf.so", "-T", "plt.ld"],
        &["-shared", call, "-T", "plt.ld"],
        &["-static", plain, "-T", "tocbss.ld"],
        &["-pie", call, "libf.so", "-z", "now", "-T", "tocbss.ld"],
    ];
    let mut bad = Vec::new();
    for args in cases {
        let image = link(&dir, "ld", "ppc64.out", args).unwrap();
        if let Some(why) = protected(&image, ".w", &[0x1000, 0x10000]) {
            bad.push(format!("{args:?}: {why}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Severity: valid link refused (category D).
///
/// Reference rule: GNU ld 2.44's 32-bit PowerPC scripts (`elf32ppclinux`,
/// every output kind, lazy and `-z now`) have a `.branch_lt` statement
/// (`.branch_lt : { *(.branch_lt) }` between `.dynamic` and `.got`), and an
/// `INSERT BEFORE/AFTER` names any statement of the default script whether
/// or not it collects input: GNU ld links `SECTIONS { .w : { KEEP(*(.wtab))
/// } } INSERT AFTER .branch_lt;` and the freestanding program exits 7 under
/// qemu-ppc.
///
/// Repro: bald as `ld -static` refuses the link ("cannot INSERT: section
/// .branch_lt not found"); every other statement of the 2.44 scripts of
/// i386, x86-64, AArch64, RISC-V, s390x, ARM, LoongArch, ppc64, SuperH, m68k
/// and sparc64 is accepted. The case A34-INSERTRUN-03's repair (ARM
/// `.rela.*`, LoongArch `.iplt`) did not list.
///
/// Offender: `crates/bald-layout-insert-contract/src/lib.rs` `default_anchor`
/// (`.branch_lt` accepted only for 64-bit PowerPC).
#[test]
fn a34_insertrun3_03_gnu_ppc32_insert_at_branch_lt_links() {
    if !have(&["llvm-mc", "qemu-ppc-static"]) {
        return;
    }
    let dir = scratch("03");
    let obj = llvm_mc(
        &dir,
        "powerpc-linux-gnu",
        "p",
        ".text\n.globl _start\n_start:\n li 0, 1\n li 3, 7\n sc\n\
         .section .wtab,\"aw\"\n.globl wtab\nwtab: .long 1, 2\n.data\n.long 5\n",
    );
    let mut failures = Vec::new();
    for side in ["AFTER", "BEFORE"] {
        let script = format!("{side}.ld");
        std::fs::write(dir.join(&script), format!("{WTAB}{side} .branch_lt;\n")).unwrap();
        match link(&dir, "ld", "ppc.out", &["-static", obj.to_str().unwrap(), "-T", &script]) {
            Ok(image) => {
                let code = Command::new("qemu-ppc-static").arg(&image).output().unwrap().status.code();
                if code != Some(7) {
                    failures.push(format!("{side}: exit {code:?}, not 7"));
                }
            }
            Err(e) => failures.push(format!("{side}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: crash (category A: the program faults before `main`).
///
/// Reference rule: an `INSERT` script keeps LLD's default layout, which
/// allocates the ELF and program headers at the image base in the first
/// PT_LOAD (with PT_PHDR), where `__ehdr_start` and static glibc's
/// `_dl_aux_init` (and ld.so, through PT_PHDR) find them; an address
/// expression on an inserted description (`.pl ALIGN(64) :`, `.ro1
/// 0x7000000 :`) moves only that section, and `--section-start=NAME=ADDR`
/// overrides it. LLD 23.1.1 links each case below and the program, which
/// reads the ELF magic through `__ehdr_start`, exits 0.
///
/// Repro: bald as `ld.lld`: (1) `-static`, `SECTIONS { .pl ALIGN(64) : {
/// *(.pl) } } INSERT AFTER .data;` (also `ALIGN(8)`, `.pl . :`, `.pl
/// 0x5000000 :`, `INSERT BEFORE .bss`; x86-64 and AArch64): the headers'
/// own read-only PT_LOAD and PT_PHDR disappear (first PT_LOAD at file offset
/// 0x1000), `__ehdr_start` (0x200000) is unmapped and the program
/// segfaults; `.pl : ALIGN(64)` (no address expression) keeps them.
/// (2) `.ro1 0x7000000 :` / `.ro1 ALIGN(16) :` `INSERT AFTER .text` with
/// `--section-start=.ro1=0x7000000`, `-static` and `-pie`: the image starts
/// at 0x7000000 with `.ro1` and the headers are in no PT_LOAD. glibc C
/// programs whose first section is read-only survive (1) but crash in (2) in
/// `_dl_aux_init` (static) or in ld.so (`-pie`, non-PIE): seen as `.pl1
/// ALIGN(4096) : { ... } INSERT AFTER .data` with
/// `--section-start=.pl1=0x6100000`, and `.pl0 ALIGN(64)` fragments with
/// `-Tdata=0x2000000`. GNU mode is right.
///
/// Offender: ld.lld-mode INSERT address replay of addressed inserted
/// descriptions (`crates/bald-layout-assign-addresses/src/insert.rs` `assign`,
/// `split_addresses`; `crates/bald-layout-builtin-segments/src/lib.rs`
/// `layout_reusing`, header placement once a placed address exists).
#[test]
fn a34_insertrun3_04_lld_addressed_insert_section_keeps_headers_mapped() {
    if !have(&["llvm-mc"]) {
        return;
    }
    let dir = scratch("04");
    let obj = llvm_mc(
        &dir,
        "x86_64-linux-gnu",
        "e",
        ".globl _start\n.text\n_start:\n movl __ehdr_start(%rip), %edi\n movl ro1(%rip), %eax\n addl %eax, %edi\n\
         subl $0x464c4586, %edi\n movl $60, %eax\n syscall\n.section .ro1,\"a\"\n.globl ro1\nro1: .long 7\n\
         .data\n.long 3\n.section .pl,\"aw\"\n.long 4\n",
    );
    std::fs::write(dir.join("pl.ld"), "SECTIONS { .pl ALIGN(64) : { *(.pl) } } INSERT AFTER .data;\n").unwrap();
    std::fs::write(dir.join("abs.ld"), "SECTIONS { .ro1 0x7000000 : { *(.ro1) } } INSERT AFTER .text;\n").unwrap();
    std::fs::write(dir.join("align.ld"), "SECTIONS { .ro1 ALIGN(16) : { *(.ro1) } } INSERT AFTER .text;\n").unwrap();
    let o = obj.to_str().unwrap();
    let start = "--section-start=.ro1=0x7000000";
    let cases: [&[&str]; 5] = [
        &["-static", o, "-T", "pl.ld"],
        &["-static", o, "-T", "abs.ld", start],
        &["-pie", o, "-T", "abs.ld", start],
        &["-static", o, "-T", "align.ld", start],
        &["-pie", o, "-T", "align.ld", start],
    ];
    let mut failures = Vec::new();
    for args in cases {
        let image = link(&dir, "ld.lld", "e.out", args).unwrap();
        let code = Command::new(&image).output().unwrap().status.code();
        if code != Some(0) {
            failures.push(format!("{args:?}: exit {code:?} (LLD 23 exits 0)"));
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}

/// Severity: crash (category A); the m68k case of A34-INSERTRUN2-04 (not
/// counted separately).
///
/// Reference rule: GNU ld 2.44's lazy-binding m68k scripts (`m68kelf`, every
/// output kind) end RELRO before `.got` (`.dynamic ... . =
/// DATA_SEGMENT_RELRO_END (0, .); .got : { *(.got.plt) *(.igot.plt) *(.got)
/// *(.igot) } .data`), as ARM's (A34-INSERTRUN-07) and sparc64's
/// (A34-INSERTRUN2-04) do, so `INSERT AFTER .got` puts `.w` after the RELRO
/// end (GNU: `.w` at 0x80004000, RELRO ends 0x80004000, `-static`).
///
/// Repro: bald as `ld` ends PT_GNU_RELRO after `.w` (`.w` at 0x80003ff0,
/// RELRO 0x80003fec..0x80004000; also `-pie`, non-PIE, `-shared`), so the
/// loader's RELRO `mprotect` makes it read-only and a store faults. The
/// `-z now` scripts agree. Same offender as A34-INSERTRUN2-04 (`insert_relro`
/// excepts only ARM), listed so its repair covers m68k too.
#[test]
fn a34_insertrun3_05_gnu_m68k_insert_after_got_stays_writable() {
    if !have(&["llvm-mc", "readelf"]) {
        return;
    }
    let dir = scratch("05");
    let obj = llvm_mc(
        &dir,
        "m68k-linux-gnu",
        "m",
        ".text\n.globl _start\n_start: .long 0\n.section .data.rel.ro,\"aw\"\n.long 1\n\
         .section .wtab,\"aw\"\n.globl wtab\nwtab: .long 1, 2, 3, 4\n.data\n.long 5\n",
    );
    std::fs::write(dir.join("w.ld"), format!("{WTAB}AFTER .got;\n")).unwrap();
    let mut bad = Vec::new();
    for mode in ["-static", "-pie", "-shared"] {
        let args = [mode, obj.to_str().unwrap(), "-T", "w.ld"];
        let image = link(&dir, "ld", "m.out", &args).unwrap();
        if let Some(why) = protected(&image, ".w", &[0x1000]) {
            bad.push(format!("{args:?}: {why}"));
        }
    }
    assert!(bad.is_empty(), "{bad:#?}");
}

/// Severity: valid link refused (category D).
///
/// Reference rule: LLD 23 with `--eh-frame-hdr` creates its `.eh_frame_hdr`
/// synthetic section before it processes `INSERT` commands, whether or not
/// any input has an `.eh_frame` (it is dropped later if empty), so `SECTIONS
/// { .xx : { LONG(1) } } INSERT AFTER .eh_frame_hdr;` (or BEFORE) links for
/// an assembler program without any unwind section and the program below
/// exits 7 (x86-64, i386, AArch64, RISC-V, s390x, ARM, LoongArch, ppc64le,
/// ppc32; static, non-PIE, PIE, shared). Without `--eh-frame-hdr` LLD
/// refuses ("unable to insert .xx after .eh_frame_hdr").
///
/// Repro: bald as `ld.lld --eh-frame-hdr` refuses ("cannot INSERT: section
/// .eh_frame_hdr not found"). A34-INSERTRUN-06's repair makes bald write the
/// header when an `.eh_frame` exists without FDEs (its listed case); with no
/// `.eh_frame` input at all the anchor is still missing.
///
/// Offender: ld.lld-mode `.eh_frame_hdr` creation (only with an `.eh_frame`
/// output) and `crates/bald-layout-insert-contract/src/lib.rs`
/// `lld_synthetic`.
#[test]
fn a34_insertrun3_06_lld_insert_at_eh_frame_hdr_without_eh_frame_links() {
    if !have(&["llvm-mc"]) {
        return;
    }
    let dir = scratch("06");
    let obj = llvm_mc(&dir, "x86_64-linux-gnu", "x", ".globl _start\n_start: mov $60, %eax\n mov $7, %edi\n syscall\n");
    let mut failures = Vec::new();
    for side in ["AFTER", "BEFORE"] {
        let script = format!("{side}.ld");
        std::fs::write(dir.join(&script), format!("SECTIONS {{ .xx : {{ LONG(1) }} }} INSERT {side} .eh_frame_hdr;\n"))
            .unwrap();
        match link(&dir, "ld.lld", "x.out", &["--eh-frame-hdr", obj.to_str().unwrap(), "-T", &script]) {
            Ok(image) => {
                let code = Command::new(&image).output().unwrap().status.code();
                if code != Some(7) {
                    failures.push(format!("{side}: exit {code:?}, not 7"));
                }
            }
            Err(e) => failures.push(format!("{side}: {e}")),
        }
    }
    assert!(failures.is_empty(), "{failures:#?}");
}
