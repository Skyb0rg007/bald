#![cfg(target_os = "linux")]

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
