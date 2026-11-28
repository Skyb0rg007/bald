#![cfg(target_os = "linux")]
//! `-order_file` moves atoms: their alignment residues, their loads, their
//! FDEs and repeated names, by bald (fresh and retained) and ld64.lld.

use crate::dylib_link_fixture::{ARCHES, DylibLinks};
use crate::elf_carrier::run_carrier;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_test_support_macho::lld_pairs::Image;
use bald_test_support_macho::macho::have_tools;
use std::collections::BTreeMap;
use std::path::Path;

/// A probe that exits 42 when an aligned 16-byte load of `_vector` reads 1.
fn vector_probe(arch: &str) -> &'static str {
    if arch == "x86_64" {
        "movaps _vector(%rip),%xmm0\nmovd %xmm0,%eax\ncmp $1,%eax\njne 1f\nmov $42,%edi\njmp 2f\n1:mov $99,%edi\n2:mov $60,%eax\nsyscall\n"
    } else {
        "adrp x0,_vector@PAGE\nadd x0,x0,_vector@PAGEOFF\nldr q0,[x0]\numov w1,v0.s[0]\ncmp w1,#1\nb.ne 1f\nmov x0,#42\nb 2f\n1:mov x0,#99\n2:mov x8,#93\nsvc #0\n"
    }
}

#[test]
fn reordered_atoms_keep_congruence_and_aligned_loads() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    let dir = t.md.dir.path();
    let order = t.path("order");
    std::fs::write(&order, "_tail\n_vector\n_odd\n_probe\n").unwrap();
    let order = order.to_str().unwrap();
    for arch in ARCHES {
        let code = vector_probe(arch);
        let obj = t.cc(
            arch,
            &format!(
                ".text\n.globl _probe,_duplicate\n_probe:\n{code}_duplicate:\n{code}.data\n.p2align 5\n.space 3\n\
                 .globl _odd\n_odd:.space 29\n.globl _vector\n_vector:.quad 1,2\n.space 17\n.globl _tail\n\
                 _tail:.byte 7\n.subsections_via_symbols\n"
            ),
        );
        let partial = t.partial(arch, &[&obj], "partial.o");
        let variants: [&[&str]; 4] = [
            &[],
            &["-order_file", order],
            &["-order_file", order, "-dead_strip"],
            &["-order_file", order, "--icf=all"],
        ];
        for input in [&obj, &partial] {
            for flags in variants {
                for reference in [true, false] {
                    let path = t.link(arch, &[input], flags, reference, false);
                    let image = Image::read(&path);
                    if flags.contains(&"--icf=all") {
                        assert_eq!(image.value("_probe"), image.value("_duplicate"), "{arch} {flags:?}");
                    }
                    for (name, residue) in [("_odd", 3), ("_vector", 0), ("_tail", 1)] {
                        if !reference || name == "_vector" {
                            assert_eq!(
                                image.value(name) % 32,
                                residue,
                                "{arch} {flags:?} {name} reference={reference}"
                            );
                        }
                    }
                    run_carrier(&path, "_probe", arch, dir);
                }
            }
        }
        let ordered = ["-order_file", order];
        for _ in 0..2 {
            run_carrier(&t.link(arch, &[&obj], &ordered, false, true), "_probe", arch, dir);
        }
        // Grow a neighboring atom, preserving the vector's original alignment.
        let extra = t.cc(arch, ".data\n.globl _new\n_new:.space 73\n.subsections_via_symbols\n");
        let warm = t.link(arch, &[&extra, &obj], &ordered, false, true);
        let fresh = t.link(arch, &[&extra, &obj], &ordered, false, false);
        for name in ["_odd", "_vector", "_tail"] {
            assert_eq!(Image::read(&warm).value(name) % 32, Image::read(&fresh).value(name) % 32, "{arch} {name}");
        }
        run_carrier(&fresh, "_probe", arch, dir);
        run_carrier(&warm, "_probe", arch, dir);
    }
}

#[test]
fn order_file_keeps_first_occurrence_of_repeated_symbol() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    let order = t.path("order.txt");
    std::fs::write(&order, "_a\n_b\n_a\n").unwrap();
    for arch in ARCHES {
        let obj = t.cc(arch, ".text\n.globl _a, _b\n_a:ret\n_b:ret\n.subsections_via_symbols\n");
        for reference in [true, false] {
            let image =
                Image::read(&t.link(arch, &[&obj], &["-order_file", order.to_str().unwrap()], reference, false));
            assert!(image.value("_a") < image.value("_b"), "{arch} reference={reference}");
        }
    }
}

/// A ULEB128 at `at`, and where it ends.
fn uleb(data: &[u8], mut at: usize) -> (u64, usize) {
    let (mut value, mut shift) = (0, 0);
    loop {
        let byte = data[at];
        at += 1;
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return (value, at);
        }
        shift += 7;
    }
}

/// A `width`-byte little-endian integer at `at`, sign-extended when `signed`.
fn word(data: &[u8], at: usize, width: usize, signed: bool) -> u64 {
    let mut bytes = [0u8; 8];
    bytes[..width].copy_from_slice(&data[at..at + width]);
    if signed && data[at + width - 1] & 0x80 != 0 {
        bytes[width..].fill(0xff);
    }
    u64::from_le_bytes(bytes)
}

/// The width of a pointer-encoded value.
fn encoded_width(encoding: u8) -> usize {
    if [0, 4, 12].contains(&(encoding & 15)) { 8 } else { 4 }
}

/// `_f`'s and `_g`'s FDEs both start at their functions, and the one LSDA
/// pointer reaches the `0x42` table.
fn assert_fdes_follow_functions(path: &Path) {
    let image = Image::read(path);
    let section = image.section("__TEXT", "__eh_frame").unwrap();
    let (start, size, offset) = (section.address, section.size, section.file_offset);
    let data = &image.data[offset as usize..][..size as usize];
    let mut cies: BTreeMap<usize, BTreeMap<u8, u8>> = BTreeMap::new();
    let (mut targets, mut lsdas) = (Vec::new(), Vec::new());
    let mut at = 0;
    while at + 8 <= data.len() {
        let (length, cie) = (Le::get_at::<u32>(data, at) as usize, Le::get_at::<u32>(data, at + 4) as usize);
        if length == 0 {
            break;
        }
        let end = at + 4 + length;
        assert!(end <= data.len(), "{}", path.display());
        if cie == 0 {
            let body = &data[at + 8..end];
            let mut cursor = body[1..].iter().position(|&b| b == 0).unwrap() + 2;
            let augmentation = &body[1..cursor - 1];
            for _ in 0..4 {
                cursor = uleb(body, cursor).1;
            }
            let mut encodings = BTreeMap::new();
            for &letter in &augmentation[1..] {
                assert!(b"LR".contains(&letter), "{}", path.display());
                encodings.insert(letter, body[cursor]);
                cursor += 1;
            }
            cies.insert(at, encodings);
        } else {
            let encoding = &cies[&(at + 4 - cie)];
            let pc = encoding[&b'R'];
            let width = encoded_width(pc);
            let value = word(data, at + 8, width, [0, 11, 12].contains(&(pc & 15)));
            targets.push((start + (at + 8) as u64).wrapping_add(value));
            if let Some(&lsda) = encoding.get(&b'L') {
                let (length, cursor) = uleb(data, at + 8 + 2 * width);
                let lsda_width = encoded_width(lsda);
                assert!(length >= lsda_width as u64, "{}", path.display());
                let delta = word(data, cursor, lsda_width, true);
                lsdas.push((start + cursor as u64).wrapping_add(delta));
            }
        }
        at = end;
    }
    for name in ["_f", "_g"] {
        assert!(targets.contains(&image.value(name)), "{} {name}: {targets:x?}", path.display());
    }
    assert_eq!(lsdas.len(), 1, "{}", path.display());
    assert_eq!(image.u64(lsdas[0]), 0x42, "{}", path.display());
}

/// DWARF rather than compact unwind is forced; the x86 assembler resolves
/// the FDE's pc_begin without emitting a relocation.
#[test]
fn implicit_fde_follows_moved_function() {
    if !have_tools() {
        eprintln!("skipping: clang/llvm tools for Mach-O are missing");
        return;
    }
    let t = DylibLinks::new();
    let arch = "x86_64";
    let obj = t.cc(
        arch,
        ".text\n.globl _f,_g\n_f:\n.cfi_startproc\n.cfi_lsda 16,Llsda\n.cfi_escape 0x0f,0x02,0x77,0x00\nret\n\
         .cfi_endproc\n_g:\n.cfi_startproc\nnop\nret\n.cfi_endproc\n.section __TEXT,__gcc_except_tab\n\
         Llsda:.quad 0x42\n.subsections_via_symbols\n",
    );
    let order = t.path("order");
    std::fs::write(&order, "_g\n_f\n").unwrap();
    let ordered = ["-order_file", order.to_str().unwrap()];
    let partial = t.partial(arch, &[&obj], "unwind-partial.o");
    let exported = [&["-dead_strip", "-exported_symbol", "_f", "-exported_symbol", "_g"][..], &ordered].concat();
    for input in [&obj, &partial] {
        for reference in [true, false] {
            assert_fdes_follow_functions(&t.link(arch, &[input], &exported, reference, false));
        }
    }
    for reference in [true, false] {
        assert_fdes_follow_functions(&t.link(arch, &[&obj], &ordered, reference, false));
    }
    for _ in 0..2 {
        assert_fdes_follow_functions(&t.link(arch, &[&obj], &ordered, false, true));
    }
    let extra = t.cc(arch, ".text\n.globl _extra\n_extra:.space 4096,0x90\nret\n");
    assert_fdes_follow_functions(&t.link(arch, &[&extra, &obj], &ordered, false, true));
}
