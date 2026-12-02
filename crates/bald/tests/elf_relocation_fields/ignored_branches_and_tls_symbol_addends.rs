#![cfg(target_os = "linux")]
//! Decoded instruction destinations and ELF fields under bald's GNU and LLD
//! personalities and the reference LLD: AArch64 PLT32 data words, branches
//! to ignored undefined symbols on ARM, Thumb, PPC32 and AArch64, and TLS
//! initial-exec symbol addends on x86-64, PPC64 and LoongArch.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::{Path, PathBuf};

const IE_GOT: &str = "initial-exec TLS GOT relocation";
const ELFV1: &str = "ppc64 ELFv1 ABI is incompatible with ELFv2 in LLD mode; start with --flavor ld.bfd or run as ld.bfd for an ELFv1 link";

/// bald as `ld` and `ld.lld`, and the reference LLD.
fn drivers(t: &AsmLinks) -> [PathBuf; 3] {
    [t.bald("ld.bfd"), t.bald("ld.lld"), reference_lld_path(Flavor::LdLld)]
}

fn link(t: &AsmLinks, linker: &Path, args: &[&str]) -> Image {
    let _ = std::fs::remove_file(t.path("out"));
    t.link_to_ok(linker, "out", args, false);
    Image::read(&t.path("out"))
}

/// The link fails with `diagnostic`, writing no output.
fn refused(t: &AsmLinks, linker: &Path, args: &[&str], diagnostic: &str) {
    let _ = std::fs::remove_file(t.path("out"));
    let output = t.link_to(linker, "out", args, false);
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(!output.status.success() && !t.path("out").exists(), "{} {args:?}", linker.display());
    assert!(stderr.contains(diagnostic), "{} {args:?}: {stderr}", linker.display());
}

fn word(bytes: &[u8], big: bool) -> u32 {
    let bytes = bytes[..4].try_into().unwrap();
    if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
}

fn signed(value: u32, bits: u32) -> i64 {
    i64::from(((value << (32 - bits)) as i32) >> (32 - bits))
}

/// The sign-extended low half of the big-endian word at `at`.
fn half(bytes: &[u8], at: usize) -> i64 {
    signed(word(&bytes[at..], true) & 0xffff, 16)
}

/// PLT-relative words are valid in data as well as in code.
#[test]
fn aarch64_data_plt32_words_reach_definitions_or_plt_entries() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let provider = t.obj_for(
        "provider",
        "aarch64-linux-gnu",
        &[],
        ".text\n.globl provider\n.type provider,%function\nprovider: ret\n",
    );
    t.link_to_ok(&reference_lld_path(Flavor::LdLld), "provider.so", &["-shared", &provider], false);
    for target in ["weak", "defined", "preemptible"] {
        let definition = if target == "weak" {
            ".weak hook\n.type hook,%function\n"
        } else {
            ".globl hook\n.type hook,%function\nhook: ret\n"
        };
        let source = format!(
            ".text\n.globl _start\n_start: ret\n{definition}\n.section .rodata,\"a\"\n.globl table\ntable: .reloc .,R_AARCH64_PLT32,hook\n.word 0\n"
        );
        let obj = t.obj_for("table", "aarch64-linux-gnu", &[], &source);
        let modes: &[&str] = if target == "preemptible" { &["-shared"] } else { &["-pie", "-no-pie"] };
        for linker in drivers(&t) {
            for &mode in modes {
                let image =
                    link(&t, &linker, &[mode, "--no-as-needed", "-z", "dynamic-undefined-weak", &obj, "provider.so"]);
                let place = image.symbol("table");
                let delta = word(image.bytes_at(place, 4), false) as i32;
                let expected = if target == "defined" { image.symbol("hook") } else { image.expect(".plt").addr + 32 };
                assert_eq!(place.wrapping_add_signed(delta.into()), expected, "{target} {} {mode}", linker.display());
            }
        }
    }
}

/// Ignored strong references retain branch instructions and frontend policy.
#[test]
fn ignored_undefined_calls_keep_arm_and_thumb_frontend_policy() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let source = ".syntax unified\n.text\n.globl _start\n_start: bl missing\nbx lr\n.thumb\n.globl thumb\n.thumb_func\nthumb: bl missing\nbx lr\n";
    let [gnu, _, reference] = drivers(&t);
    for weak in [false, true] {
        let obj = t.obj_for(
            "arm",
            "arm-linux-gnueabihf",
            &[],
            &format!("{source}{}", if weak { ".weak missing\n" } else { "" }),
        );
        for linker in drivers(&t) {
            let image = link(&t, &linker, &["--unresolved-symbols=ignore-all", &obj]);
            let place = image.symbol("_start");
            let instruction = word(image.bytes_at(place, 4), false);
            let thumb = image.bytes_at(image.symbol("thumb") & !1, 4).to_vec();
            let why = format!("{} weak={weak}: {instruction:#x} {thumb:02x?}", linker.display());
            if weak && linker != reference {
                assert!(instruction == 0xe320_f000 && thumb == [0xaf, 0xf3, 0x00, 0x80], "{why}");
            } else if linker == gnu {
                assert_eq!(instruction & 0xff00_0000, 0xeb00_0000, "{why}");
                assert_eq!(place as i64 + 8 + (signed(instruction & 0xff_ffff, 24) << 2), 0, "{why}");
                assert_ne!(thumb, [0xaf, 0xf3, 0x00, 0x80], "{why}");
            } else {
                assert!(instruction == 0xebff_ffff && thumb == [0x00, 0xf0, 0x00, 0xf8], "{why}");
            }
        }
    }
}

#[test]
fn ignored_undefined_ppc32_calls_reach_zero_directly_or_through_a_thunk() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = t.obj_for("ppc", "powerpc-linux-gnu", &[], ".text\n.globl _start\n_start: bl missing\nblr\n");
    let [.., reference] = drivers(&t);
    for linker in drivers(&t) {
        let low: &[&[&str]] = if linker == reference { &[&[]] } else { &[&[], &["-Ttext=0x1000", "--image-base=0"]] };
        for flags in low {
            let image = link(&t, &linker, &[&["--unresolved-symbols=ignore-all", &obj][..], *flags].concat());
            let why = format!("{} {flags:?}", linker.display());
            let place = image.symbol("_start");
            let instruction = word(image.bytes_at(place, 4), true);
            let target = (place as i64 + signed(instruction & 0x3ff_fffc, 26)) as u64 & 0xffff_ffff;
            assert_ne!(target, place, "{why}");
            if !flags.is_empty() {
                assert_eq!(target, 0, "{why}");
                continue;
            }
            // The long thunk's LIS/ADDI construct the real zero target.
            let short = image.bytes_at(target, 16);
            let (thunk, destination) = if short[..4] == [0x7c, 0x08, 0x02, 0xa6] {
                let long = image.bytes_at(target, 32);
                (long, target as i64 + 8 + (half(long, 16) << 16) + half(long, 20))
            } else {
                (short, (half(short, 0) << 16) + half(short, 4))
            };
            assert_eq!(destination & 0xffff_ffff, 0, "{why}: {thunk:02x?}");
            assert_eq!(thunk[thunk.len() - 4..], [0x4e, 0x80, 0x04, 0x20], "{why}: {thunk:02x?}");
        }
    }
}

#[test]
fn ignored_undefined_aarch64_conditional_branches_follow_frontend_policy() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let source = ".text\n.globl _start\n_start: cbz x0,missing\ntbz x0,#1,missing\nb.eq missing\nret\n";
    let obj = t.obj_for("branches", "aarch64-linux-gnu", &[], source);
    let [gnu, lld, reference] = drivers(&t);
    refused(&t, &gnu, &["--unresolved-symbols=ignore-all", &obj], "conditional branch to undefined symbol");
    for linker in [lld, reference] {
        let image = link(&t, &linker, &["--unresolved-symbols=ignore-all", &obj]);
        let place = image.symbol("_start");
        let words: Vec<u32> = (0..3).map(|n| word(image.bytes_at(place + 4 * n, 4), false)).collect();
        assert_eq!(words, [0xb400_0020, 0x3608_0020, 0x5400_0020], "{}", linker.display());
    }
}

/// A symbol addend must change the TLS value, never the slot address.
#[test]
fn x86_64_initial_exec_addends_change_values_not_slots() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let obj = t.obj(
        "ie",
        ".text\n.globl _start\n_start: movq x@gottpoff+8(%rip),%rax\nret\n.section .tdata,\"awT\",@progbits\n.p2align 3\n.globl x\nx: .quad 3,7\n",
    );
    let [gnu, lld, reference] = drivers(&t);
    for linker in drivers(&t) {
        for mode in ["-pie", "-no-pie"] {
            let image = link(&t, &linker, &[mode, &obj]);
            let instruction = image.bytes_at(image.symbol("_start"), 7);
            assert_eq!(instruction[..3], [0x48, 0xc7, 0xc0]);
            let offset = word(&instruction[3..], false) as i32;
            assert_eq!(offset, if linker == gnu { -16 } else { -8 }, "{} {mode}", linker.display());
        }
    }
    for linker in [&gnu, &lld] {
        refused(&t, linker, &["-shared", &obj], IE_GOT);
    }
    let native = t.obj(
        "native",
        ".text\n.globl _start\n_start: mov $158,%eax\nmov $0x1002,%edi\nlea block+16(%rip),%rsi\nsyscall\nmovq x@gottpoff+8(%rip),%rax\nmov %fs:(%rax),%edi\nmov $60,%eax\nsyscall\n.section .tdata,\"awT\",@progbits\n.p2align 3\nx: .quad 3,7\n.data\nblock: .quad 3,7\n",
    );
    for (linker, expected) in [(gnu, 3), (lld, 7), (reference, 7)] {
        link(&t, &linker, &[&native]);
        assert_eq!(t.exit_code("out"), Some(expected), "{}", linker.display());
    }
}

/// LLD rejects explicit ELFv1 inputs before TLS relaxation; GNU supports
/// them. The same slot is shared by both halves and duplicates, with the
/// addend in the loader record rather than in either instruction's slot
/// address.
#[test]
fn ppc64_initial_exec_addends_key_slots_and_loader_records() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let [gnu, lld, reference] = drivers(&t);
    for (triple, abi, big) in
        [("powerpc64le-linux-gnu", 2, false), ("powerpc64-linux-gnu", 2, true), ("powerpc64-linux-gnu", 1, true)]
    {
        let source = format!(
            ".abiversion {abi}\n.text\n.globl _start\n_start: addis 3,2,(x+8)@got@tprel@ha\nld 3,(x+8)@got@tprel@l(3)\nblr\n.section .tdata,\"awT\",@progbits\n.p2align 3\n.globl x\nx: .quad 3,7\n"
        );
        let ppc = t.obj_for("ppc", triple, &[], &source);
        for linker in [&lld, &reference] {
            if abi == 1 {
                let diagnostic = if *linker == reference { "ABI version 1 is not supported" } else { ELFV1 };
                refused(&t, linker, &[&ppc], diagnostic);
            } else {
                let image = link(&t, linker, &[&ppc]);
                let place = image.symbol("_start");
                let words = [0, 4].map(|n| word(image.bytes_at(place + n, 4), big));
                assert_eq!(words, [0x6000_0000, 0x3c6d_0000], "{triple} {}", linker.display());
            }
        }
        let image = link(&t, &gnu, &[&ppc]);
        let got = image.contents(image.expect(".got"));
        let last: [u8; 8] = got[got.len() - 8..].try_into().unwrap();
        let slot = if big { i64::from_be_bytes(last) } else { i64::from_le_bytes(last) };
        assert_eq!(slot, -0x7000 + 8, "{triple} {abi}");
        for hidden in [false, true] {
            let definition =
                if hidden { ".section .tdata,\"awT\",@progbits\n.globl x\n.hidden x\nx: .quad 3,7\n" } else { "" };
            for addend in [0i64, 8, -8] {
                let source = format!(
                    ".abiversion {abi}\n.text\n.globl _start\n_start: addis 3,2,(x{addend:+})@got@tprel@ha\nld 3,(x{addend:+})@got@tprel@l(3)\nblr\n{definition}"
                );
                let obj = t.obj_for("keyed", triple, &[], &source);
                let image = link(&t, &gnu, &["-shared", &obj]);
                let tprel: Vec<_> =
                    image.rela_entries(".rela.dyn").into_iter().filter(|(info, ..)| *info as u32 == 73).collect();
                let why = format!("{triple} {abi} hidden={hidden} {addend}: {tprel:?}");
                assert!(tprel.len() == 1 && tprel[0].2 as i64 == addend, "{why}");
                assert_eq!(tprel[0].0 >> 32 == 0, hidden, "{why}");
                if addend != 0 {
                    refused(&t, &lld, &["-shared", &obj], if abi == 2 { IE_GOT } else { ELFV1 });
                }
            }
        }
    }
}

#[test]
fn loongarch_initial_exec_addends_relax_or_are_refused() {
    let Some(t) = AsmLinks::ready(&["clang"], false) else { return };
    let source = ".text\n.globl _start\n_start: pcalau12i $a0,%ie_pc_hi20(x+8)\nld.d $a0,$a0,%ie_pc_lo12(x+8)\nret\n.section .tdata,\"awT\",@progbits\n.globl x\nx: .dword 3,7\n";
    let obj = t.obj_for("loong", "loongarch64-linux-gnu", &[], source);
    let [gnu, lld, reference] = drivers(&t);
    for linker in [&lld, &reference] {
        let image = link(&t, linker, &[&obj]);
        let code = image.bytes_at(image.symbol("_start"), 8);
        assert_eq!(code, [0x00, 0x00, 0x40, 0x03, 0x04, 0x20, 0x80, 0x03], "{}", linker.display());
    }
    for linker in [&gnu, &lld] {
        refused(&t, linker, &["-shared", &obj], IE_GOT);
    }
    refused(&t, &gnu, &[&obj], IE_GOT);
}
