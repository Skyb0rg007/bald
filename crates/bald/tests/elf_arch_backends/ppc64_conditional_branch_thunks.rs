//! PowerPC64 conditional branches beyond their 16-bit reach go through a
//! thunk placed within it, compared with LLD 23 where it links the ABI.

use bald_test_support_base::elf_tools::tools_available;
use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::PathBuf;

const TARGETS: [(&str, u32); 3] =
    [("powerpc64le-linux-gnu", 2), ("powerpc64-linux-gnu", 2), ("powerpc64-linux-gnu", 1)];

fn ready() -> bool {
    tools_available(&["clang", "readelf"])
}

/// LLD and bald under both personalities for ELFv2; bald alone for ELFv1.
fn linkers(t: &AsmLinks, abi: u32) -> Vec<PathBuf> {
    if abi == 2 {
        vec![reference_lld_path(Flavor::LdLld), t.bald("ld.bfd"), t.bald("ld.lld")]
    } else {
        vec![t.bald("ld.bfd")]
    }
}

fn word(image: &Image, big: bool, address: u64) -> u32 {
    let text = image.expect(".text");
    let at = (address - text.addr) as usize;
    let bytes: [u8; 4] = image.contents(text)[at..at + 4].try_into().unwrap();
    if big { u32::from_be_bytes(bytes) } else { u32::from_le_bytes(bytes) }
}

fn signed(field: u32, bits: u32) -> i64 {
    let value = i64::from(field);
    if field >> (bits - 1) & 1 == 1 { value - (1 << bits) } else { value }
}

/// The destination of the conditional branch at `site`.
fn conditional_destination(image: &Image, big: bool, site: u64) -> u64 {
    let branch = word(image, big, site);
    assert_eq!(branch >> 26, 16, "{branch:#x} is not a conditional branch");
    site.wrapping_add_signed(signed(branch & 0xfffc, 16))
}

/// The thunk at `address` reaches `target`: a direct branch, or an
/// `addis r12,r2` / `addi` or `ld r12` / `mtctr r12` / `bctr` sequence.
fn assert_thunk(image: &Image, big: bool, address: u64, target: u64) {
    let words: Vec<u32> = (0..4).map(|n| word(image, big, address + 4 * n)).collect();
    if words[0] >> 26 == 18 {
        assert_eq!(address.wrapping_add_signed(signed(words[0] & 0x3fffffc, 26)), target);
        return;
    }
    assert_eq!(words[0] & 0xffff0000, 0x3d820000, "{words:x?}");
    assert!([0x398c0000, 0xe98c0000].contains(&(words[1] & 0xffff0000)), "{words:x?}");
    assert_eq!(words[2..], [0x7d8903a6, 0x4e800420], "{words:x?}");
    let toc = image.symbols().get(".TOC.").copied().unwrap_or_else(|| image.expect(".got").addr + 0x8000);
    let high = signed(words[0] & 0xffff, 16) << 16;
    let mut destination = toc.wrapping_add_signed(high + signed(words[1] & 0xffff, 16));
    if words[1] >> 26 == 58 {
        let table = image
            .sections
            .iter()
            .find(|s| s.kind == 1 && s.addr <= destination && destination < s.addr + s.size)
            .unwrap_or_else(|| panic!("no section holds {destination:#x}"));
        let at = (destination - table.addr) as usize;
        let bytes: [u8; 8] = image.contents(table)[at..at + 8].try_into().unwrap();
        destination = if big { u64::from_be_bytes(bytes) } else { u64::from_le_bytes(bytes) };
    }
    assert_eq!(destination, target);
}

#[test]
fn conditional_branches_out_of_reach_use_nearby_thunks() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for (target, abi) in TARGETS {
        let big = target.starts_with("powerpc64-");
        for backward in [false, true] {
            for hint in ["", "+", "-"] {
                for padding in [16, 65536] {
                    let branch =
                        format!(".section .text.start,\"ax\",@progbits\n.globl _start\n_start: beq{hint} far\nblr\n");
                    let gap = format!(".section .text.pad,\"ax\",@progbits\n.space {padding}\n");
                    let far = ".section .text.far,\"ax\",@progbits\n.globl far\n.type far,@function\nfar: blr\n";
                    let body = if backward { format!("{far}{gap}{branch}") } else { format!("{branch}{gap}{far}") };
                    let source = format!(".abiversion {abi}\n{body}.section .got,\"aw\",@progbits\n.quad .TOC.\n");
                    let object = t.obj_for("branch", target, &[], &source);
                    for linker in linkers(&t, abi) {
                        t.link_ok(&linker, &[&object]);
                        let image = Image::read(&t.path("out"));
                        let far = image.symbol("far");
                        let destination = conditional_destination(&image, big, image.symbol("_start"));
                        if padding == 16 {
                            assert_eq!(destination, far, "{target} {linker:?}");
                        } else {
                            let text = image.expect(".text");
                            assert_ne!(destination, far, "{target} {linker:?}");
                            assert!((text.addr..text.addr + text.size).contains(&destination));
                            assert_thunk(&image, big, destination, far);
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn thunks_do_not_push_another_conditional_branch_out_of_reach() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for target in ["powerpc64le-linux-gnu", "powerpc64-linux-gnu"] {
        let big = target.starts_with("powerpc64-");
        let object = t.obj_for(
            "edge",
            target,
            &[],
            ".abiversion 2\n.section .text.start,\"ax\",@progbits\n.globl _start\n_start: beq near\nbeq far\n\
             .section .text.mid,\"ax\",@progbits\n.space 32756\n\
             .section .text.near,\"ax\",@progbits\n.globl near\nnear: blr\n\
             .section .text.pad,\"ax\",@progbits\n.space 65536\n\
             .section .text.far,\"ax\",@progbits\n.globl far\nfar: blr\n\
             .section .got,\"aw\",@progbits\n.quad .TOC.\n",
        );
        for linker in linkers(&t, 2) {
            t.link_ok(&linker, &[&object]);
            let image = Image::read(&t.path("out"));
            for (offset, symbol) in [(0, "near"), (4, "far")] {
                let destination = conditional_destination(&image, big, image.symbol("_start") + offset);
                if destination != image.symbol(symbol) {
                    assert_thunk(&image, big, destination, image.symbol(symbol));
                }
            }
        }
    }
}
