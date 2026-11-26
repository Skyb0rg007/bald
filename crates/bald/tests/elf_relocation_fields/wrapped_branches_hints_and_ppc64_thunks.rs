//! Branch fields that wrap in a 32-bit address space, PowerPC branch
//! prediction hints, PowerPC64 local entries and descriptors, and the
//! PowerPC64 thunks that must keep r2, r12 and a target's high bits.

use crate::support::{assembly_image, ready};
use bald_test_support_host_tools::asm_links::AsmLinks;

const PPC64LE: &str = "powerpc64le-linux-gnu";

#[test]
fn short_branches_wrap_in_the_32_bit_address_space() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for (target, source, word) in [
        ("arm-linux-gnueabi", ".text\n.globl _start\n_start: .word 0\n.reloc _start,R_ARM_PREL31,target\n", 0x1020),
        ("powerpc-linux-gnu", ".text\n.globl _start\n_start: beq target\n", 0x41821020),
    ] {
        let image = assembly_image(
            &t,
            target,
            source,
            &["-Ttext=0xfffff000", "--defsym=target=0x20", "--defsym=wrapped=0x100000020"],
        );
        assert_eq!(image.words(".text")[0], word, "{target}");
        assert_eq!(image.symbol("wrapped"), 0x20, "{target}");
    }
}

#[test]
fn conditional_branch_hints_follow_the_relocation_and_direction() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for wide in [false, true] {
        for (absolute, taken, backwards) in
            [(true, true, false), (true, false, false), (false, true, false), (false, false, true)]
        {
            let (triple, prefix) = if wide { (PPC64LE, "PPC64") } else { ("powerpc-linux-gnu", "PPC") };
            let kind = format!(
                "{}{}",
                if absolute { "ADDR14" } else { "REL14" },
                if taken { "_BRTAKEN" } else { "_BRNTAKEN" }
            );
            let target: i64 = if absolute {
                0x10
            } else if backwards {
                0xfff0
            } else {
                0x10010
            };
            let preset = if !wide && absolute && taken { 0x41a20000 } else { 0x41820000 };
            let aa = if absolute { 2 } else { 0 };
            let source = format!(
                ".text\n.globl _start\n_start: .long {:#x}\n.reloc _start,R_{prefix}_{kind},target\n",
                preset | aa
            );
            let image =
                assembly_image(&t, triple, &source, &["-Ttext=0x10000", &format!("--defsym=target={target:#x}")]);
            let displacement = if absolute { target } else { target - 0x10000 };
            let hint =
                if wide { u32::from(taken) << 21 | 2 << 21 } else { u32::from(taken ^ (target < 0x10000)) << 21 };
            assert_eq!(
                image.words(".text")[0],
                0x41820000 | hint | (displacement as u32 & 0xfffc) | aa,
                "{prefix} {kind} backwards={backwards}"
            );
        }
    }
}

#[test]
fn ppc64_conditional_branches_reach_local_entries_and_descriptor_code() {
    if !ready() {
        return;
    }
    let t = AsmLinks::new();
    for (triple, source, word) in [
        (
            PPC64LE,
            ".text\n.abiversion 2\n.globl _start,callee\n_start: beq callee\nblr\n\
             .type callee,@function\ncallee: nop\nnop\n.localentry callee,8\nli 3,42\nblr\n",
            0x41820010,
        ),
        (
            "powerpc64-linux-gnu",
            ".text\n.abiversion 1\n.globl _start,code,target\n_start: beq target\nblr\n\
             code: li 3,42\nblr\n.section .opd,\"aw\",@progbits\n.p2align 3\n\
             .type target,@function\ntarget: .quad code,.TOC.,0\n",
            0x41820008,
        ),
    ] {
        assert_eq!(assembly_image(&t, triple, source, &[]).words(".text")[0], word, "{triple}");
    }
}

#[test]
fn ppc64_forced_pcrel_thunk_still_sets_r12() {
    if !ready() {
        return;
    }
    let source = ".text\n.abiversion 2\n.globl _start,callee\n\
                  _start: .long 0x48000001\n.reloc _start,R_PPC64_REL24_NOTOC,callee\n\
                  blr\n.type callee,@function\ncallee: nop\nnop\n.localentry callee,8\nblr\n";
    let image = assembly_image(&AsmLinks::new(), PPC64LE, source, &["--power10-stubs=yes"]);
    let words = image.words(".text");
    let offset = words[0] & 0x03fffffc;
    assert_ne!(image.symbol("_start") + u64::from(offset), image.symbol("callee"));
    let thunk = &words[offset as usize / 4..];
    assert_eq!(thunk[0] & 0xfffc0000, 0x06100000 & 0xfffc0000);
    assert_eq!(thunk[1] & 0xffff0000, 0x39800000);
}

#[test]
fn ppc64_forced_save_thunk_still_preserves_r2() {
    if !ready() {
        return;
    }
    let source = ".text\n.abiversion 2\n.globl _start,callee\n_start: bl callee\nnop\nblr\n\
                  .type callee,@function\ncallee: li 3,42\n.localentry callee,1\nblr\n";
    let words = assembly_image(&AsmLinks::new(), PPC64LE, source, &[]).words(".text");
    let offset = words[0] & 0x03fffffc;
    assert_eq!(words[offset as usize / 4], 0xf8410018);
    assert_eq!(words[1], 0xe8410018);
}

/// Follow the branch, then evaluate the emitted TOC-relative thunk's
/// addis/ori/rldicr/oris/ori sequence, independently of its tag encoding.
/// A direct wrapped branch is also a correct implementation.
#[test]
fn ppc64_far_thunk_preserves_the_high_address_bit() {
    if !ready() {
        return;
    }
    let source = ".text\n.abiversion 2\n.globl _start\n_start: bl target\n";
    let image =
        assembly_image(&AsmLinks::new(), PPC64LE, source, &["-Ttext=0x10000", "--defsym=target=0xfffffffffffffffc"]);
    let words = image.words(".text");
    let offset = words[0] & 0x03fffffc;
    let thunk = &words[offset as usize / 4..];
    if thunk.len() >= 6 && thunk[2] == 0x798c07c6 {
        let half = |n: usize| u64::from(thunk[n] & 0xffff);
        let value = half(0) << 48 | half(1) << 32 | half(3) << 16 | half(4);
        let toc = image.symbols().get(".TOC.").copied().unwrap_or(0x8000);
        assert_eq!(value.wrapping_add(toc), u64::MAX - 3);
    } else {
        let displacement = i64::from((offset ^ 0x02000000) as i32 - 0x02000000);
        assert_eq!(0x10000u64.wrapping_add_signed(displacement), u64::MAX - 3);
    }
}
