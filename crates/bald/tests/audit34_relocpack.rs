#![cfg(target_os = "linux")]
//! Round-34 audit of dynamic-relocation encodings and their options: RELR,
//! Android APS2 packing, `-z pack-relative-relocs`, IRELATIVE placement and
//! `--emit-relocs` against ld.lld 23 and GNU ld 2.42/2.44.

use bald_test_support_base::bald_executable;
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

fn scratch(name: &str) -> PathBuf {
    let dir = std::env::temp_dir().join(format!("bald-audit34-relocpack-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

/// bald under `name` (`ld.lld` or `ld`), so it takes that personality.
fn driver(dir: &Path, name: &str) -> PathBuf {
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).unwrap();
    }
    link
}

fn assemble(dir: &Path, triple: &str, name: &str, source: &str) -> PathBuf {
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

fn link(dir: &Path, flavor: &str, args: &[&str]) -> Output {
    Command::new(driver(dir, flavor)).current_dir(dir).env("BALD_CACHE", "0").args(args).output().unwrap()
}

fn linked(dir: &Path, flavor: &str, args: &[&str]) {
    let out = link(dir, flavor, args);
    assert!(out.status.success(), "bald as {flavor} {args:?}: {}", String::from_utf8_lossy(&out.stderr));
}

fn readelf(args: &[&str], image: &Path) -> String {
    let out = Command::new("llvm-readelf").args(args).arg(image).output().unwrap();
    assert!(out.status.success(), "llvm-readelf: {}", String::from_utf8_lossy(&out.stderr));
    String::from_utf8(out.stdout).unwrap()
}

/// Section header names and types (`.relr.dyn RELR`, ...).
fn section_types(image: &Path) -> Vec<(String, String)> {
    readelf(&["-S", "-W"], image)
        .lines()
        .filter_map(|line| {
            let line = line.trim_start();
            let rest = line.strip_prefix('[')?;
            let (_, rest) = rest.split_once(']')?;
            let mut fields = rest.split_whitespace();
            Some((fields.next()?.to_string(), fields.next()?.to_string()))
        })
        .collect()
}

fn has_relr(image: &Path) -> bool {
    readelf(&["-d"], image).contains("(RELR)")
}

/// `(section, type)` for each relocation record `llvm-readelf -r` prints
/// (it decodes APS2 and RELR tables).
fn relocations(image: &Path) -> Vec<(String, String)> {
    let mut section = String::new();
    let mut out = Vec::new();
    for line in readelf(&["-r", "-W"], image).lines() {
        if let Some(rest) = line.strip_prefix("Relocation section '") {
            section = rest.split('\'').next().unwrap().to_string();
        } else if let Some(kind) = line.split_whitespace().nth(2).filter(|kind| kind.starts_with("R_")) {
            out.push((section.clone(), kind.to_string()));
        }
    }
    out
}

const RELATIVE_DATA: &str = "\
.text
.globl f
f: ret
.data
.p2align 3
p: .quad p
.quad f
";

/// Severity: wrong-output (option semantics).
/// Reference: in LLD 23 `-z pack-relative-relocs` takes precedence over
/// `--pack-dyn-relocs` wherever either appears (`Driver.cpp`: the z flag sets
/// `relrPackDynRelocs`, and only without it is `--pack-dyn-relocs` consulted);
/// `-z nopack-relative-relocs` merely leaves `--pack-dyn-relocs` in charge.
/// So `-z pack-relative-relocs --pack-dyn-relocs=none` still writes
/// `.relr.dyn`, `--pack-dyn-relocs=relr -z nopack-relative-relocs` too, and
/// `-z pack-relative-relocs --pack-dyn-relocs=android` packs RELR only.
/// Repro: `ld.lld -shared -z pack-relative-relocs --pack-dyn-relocs=none t.o`
/// → bald writes no DT_RELR.
/// Offender: `bald-args-parse-b/src/core.rs` `pack_dyn_relocs` and
/// `bald-args-values` `-z [no]pack-relative-relocs` share one last-wins flag.
#[test]
fn lld_mode_pack_relative_relocs_outranks_pack_dyn_relocs() {
    let dir = scratch("precedence");
    assemble(&dir, "x86_64-linux-gnu", "t", RELATIVE_DATA);
    for (flags, relr, android) in [
        (&["-z", "pack-relative-relocs", "--pack-dyn-relocs=none"][..], true, false),
        (&["--pack-dyn-relocs=relr", "-z", "nopack-relative-relocs"][..], true, false),
        (&["-z", "pack-relative-relocs", "--pack-dyn-relocs=android"][..], true, false),
        (&["--pack-dyn-relocs=android", "-z", "pack-relative-relocs"][..], true, false),
        (&["--pack-dyn-relocs=android+relr", "-z", "nopack-relative-relocs"][..], true, true),
    ] {
        let mut args = vec!["-shared", "t.o", "-o", "t.so"];
        args.extend_from_slice(flags);
        linked(&dir, "ld.lld", &args);
        let image = dir.join("t.so");
        let types = section_types(&image);
        assert_eq!(has_relr(&image), relr, "{flags:?}: DT_RELR presence; sections {types:?}");
        assert_eq!(
            types.iter().any(|(_, kind)| kind == "ANDROID_RELA"),
            android,
            "{flags:?}: APS2; sections {types:?}"
        );
    }
}

/// Severity: wrong-output (adds a loader requirement).
/// Reference: LLD 23 adds the `GLIBC_ABI_DT_RELR` version need only for
/// `-z pack-relative-relocs` (`relrGlibc`); `--pack-dyn-relocs=relr` packs
/// RELR without it, so the output still loads on a glibc older than 2.36 or
/// on a libc that lacks the version.
/// Repro: `ld.lld -shared --pack-dyn-relocs=relr t.o libc.so.6` (libc.so.6
/// defining GLIBC_2.2.5 and GLIBC_ABI_DT_RELR) → bald needs GLIBC_ABI_DT_RELR.
/// Offender: `bald-layout-dyn/src/lib.rs` `RelrPolicy::determine` (one flag
/// for both spellings).
#[test]
fn lld_mode_pack_dyn_relocs_relr_does_not_need_glibc_abi_dt_relr() {
    let dir = scratch("relrver");
    assemble(&dir, "x86_64-linux-gnu", "libc", ".text\n.globl puts\n.type puts,@function\nputs: ret\n");
    std::fs::write(
        dir.join("libc.ver"),
        "GLIBC_2.2.5 { global: puts; local: *; };\nGLIBC_ABI_DT_RELR { } GLIBC_2.2.5;\n",
    )
    .unwrap();
    linked(
        &dir,
        "ld.lld",
        &["-shared", "-soname", "libc.so.6", "--version-script", "libc.ver", "libc.o", "-o", "libc.so.6"],
    );
    assemble(&dir, "x86_64-linux-gnu", "t", &format!("{RELATIVE_DATA}.text\ng: jmp puts@PLT\n"));
    linked(&dir, "ld.lld", &["-shared", "--pack-dyn-relocs=relr", "t.o", "libc.so.6", "-o", "relr.so"]);
    linked(&dir, "ld.lld", &["-shared", "-z", "pack-relative-relocs", "t.o", "libc.so.6", "-o", "z.so"]);
    assert!(has_relr(&dir.join("relr.so")));
    assert!(readelf(&["-V"], &dir.join("z.so")).contains("GLIBC_ABI_DT_RELR"), "control: -z pack-relative-relocs");
    let versions = readelf(&["-V"], &dir.join("relr.so"));
    assert!(
        !versions.contains("GLIBC_ABI_DT_RELR"),
        "--pack-dyn-relocs=relr must not need GLIBC_ABI_DT_RELR:\n{versions}"
    );
}

/// Severity: wrong-output (resolver ordering at load time).
/// Reference: with `--pack-dyn-relocs=android[+relr]` LLD 23 puts the
/// IRELATIVE records in `.rela.plt` (`relaIplt` takes `.rela.plt`'s name),
/// so bionic, which applies the APS2 table, then RELR, then DT_RELA, then
/// DT_JMPREL, runs IFUNC resolvers after every other relocation.
/// Repro: x86-64 `-pie --pack-dyn-relocs=android` with a non-preemptible
/// IFUNC called through its PLT → bald packs `R_X86_64_IRELATIVE` into the
/// APS2 `.rela.dyn`, which bionic applies first (before RELR in
/// `android+relr`).
/// Offender: IRELATIVE routing to the packed `.rela.dyn`
/// (`bald-output-dyn-relocs`; `bald-android-relocs` packs whatever it gets).
#[test]
fn lld_mode_android_packing_keeps_irelative_in_rela_plt() {
    let dir = scratch("iplt");
    assemble(
        &dir,
        "x86_64-linux-gnu",
        "t",
        ".text\n.globl lf\n.type lf,@gnu_indirect_function\nlf: ret\n.globl _start\n_start: call lf@PLT\nret\n\
         .data\n.p2align 3\nq: .quad q\n",
    );
    for mode in ["--pack-dyn-relocs=android", "--pack-dyn-relocs=android+relr"] {
        linked(&dir, "ld.lld", &["-pie", mode, "t.o", "-o", "t"]);
        let relocs = relocations(&dir.join("t"));
        let irelative: Vec<_> = relocs.iter().filter(|(_, kind)| kind == "R_X86_64_IRELATIVE").collect();
        assert_eq!(irelative.len(), 1, "{mode}: {relocs:?}");
        assert_eq!(irelative[0].0, ".rela.plt", "{mode}: IRELATIVE must stay out of the APS2 table: {relocs:?}");
    }
}

/// Severity: wrong-output (GNU emulation compatibility).
/// Reference: GNU ld 2.42 and 2.44 support DT_RELR only in some back ends
/// (x86, AArch64 (2.44), PowerPC64, LoongArch (2.44)); for arm, RISC-V,
/// 32-bit PowerPC, s390x, SPARC and m68k they print
/// "warning: -z pack-relative-relocs ignored" and write ordinary relative
/// relocations (no `.relr.dyn`, no GLIBC_ABI_DT_RELR need), so the output
/// keeps loading on a pre-2.36 glibc.
/// Repro: `ld -m armelf_linux_eabi -shared -z pack-relative-relocs t.o` →
/// bald writes `.relr.dyn`/DT_RELR.
/// Offender: `bald-layout-dyn/src/lib.rs` `RelrPolicy::determine` (no
/// per-emulation gate in the GNU personality).
#[test]
fn gnu_mode_pack_relative_relocs_is_ignored_where_gnu_ld_lacks_relr() {
    let dir = scratch("gnuarch");
    for (triple, emulation, word) in [
        ("armv7a-linux-gnueabihf", "armelf_linux_eabi", ".long"),
        ("riscv64-linux-gnu", "elf64lriscv", ".quad"),
        ("powerpc-linux-gnu", "elf32ppclinux", ".long"),
    ] {
        assemble(&dir, triple, "t", &format!(".data\n.p2align 3\nx: {word} x\n{word} x\n"));
        let out = link(&dir, "ld", &["-m", emulation, "-shared", "-z", "pack-relative-relocs", "t.o", "-o", "t.so"]);
        assert!(out.status.success(), "{emulation}: {}", String::from_utf8_lossy(&out.stderr));
        assert!(!has_relr(&dir.join("t.so")), "{emulation}: GNU ld ignores -z pack-relative-relocs here");
    }
}

/// Severity: wrong-output (low: larger `.rela.dyn`, different DT_RELACOUNT).
/// Reference: LLD 23 (`addRelativeReloc`: `isec.addralign >= 2 &&
/// offsetInSec % 2 == 0`) and GNU ld 2.42 (x86) put every even-addressed
/// relative relocation in `.relr.dyn`; RELR only needs even addresses (an
/// address entry may start at any even offset). Only odd addresses stay in
/// `.rela.dyn`.
/// Repro: x86-64 `-shared -z pack-relative-relocs` with `.quad sym` at
/// `.data+10` → bald keeps an `R_X86_64_RELATIVE` in `.rela.dyn`.
/// Offender: relative-relocation routing (word-aligned test before
/// `bald-elf-relr` `encode_relr_words`, which asserts word alignment).
#[test]
fn even_unaligned_relative_relocations_are_packed_as_relr() {
    let dir = scratch("even");
    assemble(&dir, "x86_64-linux-gnu", "t", ".data\n.p2align 3\np: .quad p\n.byte 0, 0\n.quad p\n.byte 0\n.quad p\n");
    for flavor in ["ld.lld", "ld"] {
        linked(&dir, flavor, &["-shared", "-z", "pack-relative-relocs", "t.o", "-o", "t.so"]);
        let relocs = relocations(&dir.join("t.so"));
        let rela: Vec<_> = relocs.iter().filter(|(section, _)| section == ".rela.dyn").collect();
        // Only the odd-addressed record at .data+0x13 stays unpacked.
        assert_eq!(rela.len(), 1, "{flavor}: {relocs:?}");
    }
}

/// Severity: wrong-output (`--emit-relocs` metadata vs LLD).
/// Reference: LLD 23 copies `--emit-relocs` records with their input types
/// even where it relaxed the instruction (`movq foo@GOTPCREL(%rip)` → `lea`
/// keeps `R_X86_64_REX_GOTPCRELX`; AArch64 TLS IE→LE keeps
/// `R_AARCH64_TLSIE_*`); GNU ld rewrites them, and bald does so in both
/// personalities.
/// Repro: `ld.lld --emit-relocs` of `movq foo@GOTPCREL(%rip), %rax` → bald
/// emits `R_X86_64_PC32`.
/// Offender: `bald-layout-assign-relocs/src/lib.rs` (`x86_relax` GOTPCREL
/// retyping is not gated on `!lld`; the AArch64 TLSIE retyping is
/// `lld || x86_relax`).
#[test]
fn lld_mode_emit_relocs_keeps_input_types_of_relaxed_sites() {
    let dir = scratch("emit");
    assemble(
        &dir,
        "x86_64-linux-gnu",
        "x",
        ".text\n.globl _start\n_start:\nmovq foo@GOTPCREL(%rip), %rax\nret\n.globl foo\nfoo: ret\n",
    );
    linked(&dir, "ld.lld", &["--emit-relocs", "x.o", "-o", "x"]);
    let x86 = relocations(&dir.join("x"));
    assert_eq!(
        x86.iter().find(|(section, _)| section == ".rela.text").map(|(_, kind)| kind.as_str()),
        Some("R_X86_64_REX_GOTPCRELX"),
        "{x86:?}"
    );
    assemble(
        &dir,
        "aarch64-linux-gnu",
        "a",
        ".text\n.globl _start\n_start:\nadrp x0, :gottprel:tv\nldr x0, [x0, :gottprel_lo12:tv]\nret\n\
         .section .tbss,\"awT\",@nobits\n.globl tv\ntv: .zero 4\n",
    );
    linked(&dir, "ld.lld", &["--emit-relocs", "a.o", "-o", "a"]);
    let a64: Vec<_> = relocations(&dir.join("a")).into_iter().map(|(_, kind)| kind).collect();
    assert_eq!(a64, ["R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21", "R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC"]);
}

/// `(r_offset, r_type)` of each dynamic relocation, from the raw `Info` field
/// (llvm-readelf 18 has no names for some of these types).
fn dynamic_types(image: &Path, wide: bool) -> Vec<(u64, u64)> {
    readelf(&["-r", "-W"], image)
        .lines()
        .filter_map(|line| {
            let mut fields = line.split_whitespace();
            let offset = u64::from_str_radix(fields.next()?, 16).ok()?;
            let info = u64::from_str_radix(fields.next()?, 16).ok()?;
            Some((offset, if wide { info & 0xffff_ffff } else { info & 0xff }))
        })
        .collect()
}

/// Severity: crash (SIGBUS in ld.so on SPARC) / wrong-output (PowerPC).
/// Reference: GNU ld 2.42 writes a dynamic relocation whose target word is
/// not naturally aligned with the target's unaligned type, which ld.so
/// stores bytewise: `R_SPARC_UA64` (sparc64), `R_PPC64_UADDR64`, and
/// `R_PPC_UADDR32` — for relative and symbolic words alike (against a
/// section symbol for the relative case). glibc applies `R_SPARC_RELATIVE`
/// and `R_SPARC_64` with a full-word store, so bald's output dies with a bus
/// error before `main` (reproduced under qemu-sparc64 with glibc 2.39: a PIE
/// with `struct __attribute__((packed)) { char c; int *p; } s = {1, &x};`).
/// Repro: `ld -shared` of `.data; .p2align 3; x: .zero 8; .byte 0; .quad x;
/// .quad gf` for sparc64 → bald `R_SPARC_RELATIVE`, `R_SPARC_64` at
/// `.data+9`/`+0x11`.
/// Offender: GNU-mode dynamic relocation typing (`bald-output-dyn-relocs`
/// `r_relative`/`r_abs64` for every site; no unaligned variant).
#[test]
fn gnu_mode_misaligned_dynamic_words_use_unaligned_relocation_types() {
    let dir = scratch("unaligned");
    let source = ".text\n.globl gf\ngf: nop\n.data\n.p2align 3\nx: .zero 8\n.byte 0\nWORD x\nWORD gf\n";
    // (triple, emulation, wide, word directive, unaligned type)
    for (triple, emulation, wide, word, unaligned) in [
        ("sparc64-linux-gnu", "elf64_sparc", true, ".quad", 54u64),
        ("powerpc64le-linux-gnu", "elf64lppc", true, ".quad", 43),
        ("powerpc-linux-gnu", "elf32ppclinux", false, ".long", 24),
    ] {
        assemble(&dir, triple, "t", &source.replace("WORD", word));
        linked(&dir, "ld", &["-m", emulation, "-shared", "t.o", "-o", "t.so"]);
        let relocs = dynamic_types(&dir.join("t.so"), wide);
        assert_eq!(relocs.len(), 2, "{emulation}: {relocs:?}");
        for (offset, kind) in &relocs {
            assert_ne!(offset % if wide { 8 } else { 4 }, 0, "{emulation}: {relocs:?}");
            assert_eq!(*kind, unaligned, "{emulation}: misaligned word at {offset:#x}: {relocs:?}");
        }
    }
}

const PROTECTED_WORDS: &str = ".text\n.globl pf\n.protected pf\n.type pf,@function\npf: nop\n\
.data\n.globl pd\n.protected pd\n.type pd,@object\n.size pd,8\npd: .zero 8\n.p2align 3\nWORD pd\nWORD pf\n";

/// Severity: wrong-output (address identity of protected symbols).
/// Reference: GNU ld 2.42 and 2.44 on x86-64 and i386 (whose back ends
/// default to `-z extern-protected-data`) keep a symbolic `R_X86_64_64` /
/// `R_386_32` for a data word naming a library's own protected object or
/// function, so the word follows a copy relocation or canonical PLT entry
/// in the executable. bald writes `R_*_RELATIVE` (bound to the library's
/// own definition). Only GOT loads of protected functions bind locally
/// (A34-ELFDYN-04).
/// Repro: `ld -shared` of `.protected pd; pd: ...; .quad pd; .quad pf` →
/// GNU `R_X86_64_64 pd`, `R_X86_64_64 pf`; bald two `R_X86_64_RELATIVE`.
/// Offender: `bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (x86 protected FUNC/OBJECT are always
/// non-preemptible, for data words as well as GOT slots).
#[test]
fn gnu_mode_x86_data_words_naming_protected_symbols_stay_symbolic() {
    let dir = scratch("protx86");
    for (triple, emulation, word, absolute) in
        [("x86_64-linux-gnu", "elf_x86_64", ".quad", 1u64), ("i386-linux-gnu", "elf_i386", ".long", 1)]
    {
        assemble(&dir, triple, "t", &PROTECTED_WORDS.replace("WORD", word));
        linked(&dir, "ld", &["-m", emulation, "-shared", "t.o", "-o", "t.so"]);
        let kinds: Vec<_> =
            dynamic_types(&dir.join("t.so"), triple.starts_with("x86_64")).into_iter().map(|(_, kind)| kind).collect();
        assert_eq!(kinds, [absolute, absolute], "{emulation}");
    }
}

/// Severity: wrong-output (protected data address goes through the loader).
/// Reference: GNU ld 2.42's PowerPC back ends (`elf64lppc`, `elf32ppclinux`)
/// bind a data word naming a library's own protected *object* locally
/// (`R_PPC64_RELATIVE` / `R_PPC_RELATIVE`), while one naming a protected
/// function stays symbolic (`R_PPC64_ADDR64` / `R_PPC_ADDR32`). bald keeps
/// both symbolic.
/// Repro: `ld -m elf64lppc -shared` of `.protected pd; .quad pd; .quad pf`
/// → GNU `RELATIVE`, `ADDR64 pf`; bald `ADDR64 pd`, `ADDR64 pf`.
/// Offender: `bald-layout-dyn-common/src/binding.rs`
/// `preemptible_export_general` (protected objects preemptible on every
/// non-x86 GNU target).
#[test]
fn gnu_mode_ppc_data_words_bind_protected_objects_locally() {
    let dir = scratch("protppc");
    for (triple, emulation, wide, word, relative, absolute) in [
        ("powerpc64le-linux-gnu", "elf64lppc", true, ".quad", 22u64, 38u64),
        ("powerpc-linux-gnu", "elf32ppclinux", false, ".long", 22, 1),
    ] {
        assemble(&dir, triple, "t", &PROTECTED_WORDS.replace("WORD", word));
        linked(&dir, "ld", &["-m", emulation, "-shared", "t.o", "-o", "t.so"]);
        let mut relocs = dynamic_types(&dir.join("t.so"), wide);
        relocs.sort_unstable();
        let kinds: Vec<_> = relocs.into_iter().map(|(_, kind)| kind).collect();
        assert_eq!(kinds, [relative, absolute], "{emulation}: (pd, pf)");
    }
}

fn uleb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

fn sleb(out: &mut Vec<u8>, mut value: i64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0) {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Rewrite every SHT_RELA section of a little-endian ELF32 object as
/// SHT_CREL (LLVM's encoding: shift 0, explicit addends), appended at the end.
fn elf32_rela_to_crel(object: &[u8]) -> Vec<u8> {
    let half = |at: usize| usize::from(u16::from_le_bytes(object[at..at + 2].try_into().unwrap()));
    let word = |bytes: &[u8], at: usize| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap());
    let shoff = word(object, 32) as usize;
    let (shentsize, shnum) = (half(46), half(48));
    let mut out = object.to_vec();
    for index in 0..shnum {
        let header = shoff + index * shentsize;
        if word(&out, header + 4) != 4 {
            continue;
        }
        let (offset, size) = (word(&out, header + 16) as usize, word(&out, header + 20) as usize);
        let mut crel = Vec::new();
        uleb(&mut crel, (size / 12) as u64 * 8 + 4);
        let (mut at, mut symbol, mut kind, mut addend) = (0u32, 0u32, 0u32, 0i32);
        for record in object[offset..offset + size].as_chunks::<12>().0 {
            let (r_offset, info, r_addend) = (word(record, 0), word(record, 4), word(record, 8) as i32);
            let delta = u64::from(r_offset.wrapping_sub(at));
            at = r_offset;
            let flags = u8::from(info >> 8 != symbol)
                | (u8::from(info & 0xff != kind) << 1)
                | (u8::from(r_addend != addend) << 2);
            if delta < 0x10 {
                crel.push((delta as u8) << 3 | flags);
            } else {
                crel.push(((delta << 3) as u8 & 0x7f) | 0x80 | flags);
                uleb(&mut crel, delta >> 4);
            }
            if flags & 1 != 0 {
                sleb(&mut crel, i64::from((info >> 8).wrapping_sub(symbol) as i32));
                symbol = info >> 8;
            }
            if flags & 2 != 0 {
                sleb(&mut crel, i64::from((info & 0xff).wrapping_sub(kind) as i32));
                kind = info & 0xff;
            }
            if flags & 4 != 0 {
                sleb(&mut crel, i64::from(r_addend.wrapping_sub(addend)));
                addend = r_addend;
            }
        }
        while !out.len().is_multiple_of(4) {
            out.push(0);
        }
        let start = out.len() as u32;
        out.extend_from_slice(&crel);
        out[header + 4..header + 8].copy_from_slice(&0x4000_0014u32.to_le_bytes());
        out[header + 16..header + 20].copy_from_slice(&start.to_le_bytes());
        out[header + 20..header + 24].copy_from_slice(&(crel.len() as u32).to_le_bytes());
        out[header + 36..header + 40].copy_from_slice(&0u32.to_le_bytes());
    }
    out
}

/// Severity: rejection (valid input).
/// Reference: CREL is defined for both ELF classes, LLVM 19+ writes it for
/// 32-bit targets (`-Wa,--crel`), and LLD 23 links an ELF32 CREL object
/// exactly as the equivalent RELA one (checked byte-for-byte on riscv32 and
/// ppc32 `-shared`, `-r` and `--emit-relocs` links of randomized inputs).
/// Repro: riscv32 object whose `.rela.data` is re-encoded as `SHT_CREL` →
/// bald: "ELF32 CREL relocations are not supported".
/// Offender: `bald-input-elf32/src/lib.rs` (`SHT_CREL => bail!`).
#[test]
fn elf32_crel_input_links_like_rela() {
    let dir = scratch("crel32");
    let rela = assemble(
        &dir,
        "riscv32-linux-gnu",
        "rela",
        ".text\n.globl f\nf: nop\n.data\n.p2align 2\nx: .zero 64\n.long x+4\n.long f\n.long x-8\n.zero 100\n.long ext+3\n",
    );
    std::fs::write(dir.join("crel.o"), elf32_rela_to_crel(&std::fs::read(&rela).unwrap())).unwrap();
    linked(&dir, "ld.lld", &["-shared", "rela.o", "-o", "rela.so"]);
    let out = link(&dir, "ld.lld", &["-shared", "crel.o", "-o", "crel.so"]);
    assert!(out.status.success(), "ELF32 CREL input: {}", String::from_utf8_lossy(&out.stderr));
    assert_eq!(
        readelf(&["-r", "-x", ".data"], &dir.join("crel.so")),
        readelf(&["-r", "-x", ".data"], &dir.join("rela.so"))
    );
}

/// Severity: rejection (internal invariant) / wrong-output (header fields).
/// Reference: LLD 23 treats an input section whose type happens to be
/// `SHT_ANDROID_RELA` (0x60000002) like any other allocated section: it is
/// copied with its own `sh_link`/`sh_entsize`, and `--pack-dyn-relocs=android`
/// packs only the synthesized `.rela.dyn`.
/// Repro: `.section .foo,"a",@0x60000002; .quad 1,2,3` plus one relative
/// word, `ld.lld -shared --pack-dyn-relocs=android` → bald:
/// "error[internal-invariant]: missing APS2 header"; without packing bald
/// rewrites `.foo`'s `sh_link` to `.dynsym` and `sh_entsize` to 1.
/// Offender: `bald-android-relocs/src/lib.rs` `finalize_headers` (every
/// section of that type is parsed as APS2) and `bald-output-tail` (header
/// fields by `sh_type`).
#[test]
fn lld_mode_android_typed_input_section_is_not_taken_for_the_packed_table() {
    let dir = scratch("aps2type");
    assemble(
        &dir,
        "x86_64-linux-gnu",
        "t",
        ".section .foo,\"a\",@0x60000002\n.quad 1,2,3\n.data\n.p2align 3\np: .quad p\n",
    );
    let out = link(&dir, "ld.lld", &["-shared", "--pack-dyn-relocs=android", "t.o", "-o", "t.so"]);
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let headers = readelf(&["-S", "-W"], &dir.join("t.so"));
    let foo: Vec<_> =
        headers.lines().find(|line| line.contains(" .foo ")).unwrap().split_whitespace().rev().take(4).collect();
    // Reversed `ES Flg Lk Inf Al` tail: Al, Inf, Lk, Flg.
    assert_eq!(foo[2], "0", ".foo keeps sh_link 0: {foo:?}");
}
