#![cfg(target_os = "linux")]
//! GNU-personality ARM links (`arm-linux-gnueabihf-ld`): Thumb branches to
//! untyped labels stay Thumb branches of their own size, a call through a
//! `--defsym` alias of an ARM function becomes BLX, and literal loads reach
//! an odd object address.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;
use bald_test_support_host_tools::have;

const TARGET: &str = "armv7a-linux-gnueabihf";

fn setup() -> Option<AsmLinks> {
    if !have(&["clang"]) {
        return None;
    }
    Some(AsmLinks::new())
}

/// Link `args` with GNU-personality bald and read `out`.
fn link(t: &AsmLinks, args: &[&str]) -> Image {
    t.link_ok(&t.bald("arm-linux-gnueabihf-ld.bfd"), args);
    Image::read(&t.path("out"))
}

/// Whether the Thumb call at the start of `.text` is BL rather than BLX.
fn starts_with_bl(image: &Image) -> bool {
    let text = image.contents(image.expect(".text"));
    u16::from_le_bytes([text[2], text[3]]) & 0x1000 != 0
}

#[test]
fn thumb_branches_to_an_untyped_local_label_keep_their_form() {
    let Some(t) = setup() else { return };
    for branch in ["bl", "b.w", "beq.w", "b.n", "beq.n"] {
        let instruction = match branch {
            "b.n" => ".hword 0xe7fe\n.reloc .-2, R_ARM_THM_JUMP11, lab".to_owned(),
            "beq.n" => ".hword 0xd0fe\n.reloc .-2, R_ARM_THM_JUMP8, lab".to_owned(),
            _ => format!("{branch} lab"),
        };
        let source = format!(
            ".syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start:\n{instruction}\n\
             .section .text.x,\"ax\"\n.thumb\nlab: bx lr\n"
        );
        let obj = t.obj_for("thumb", TARGET, &[], &source);
        let image = link(&t, &[&obj]);
        assert_eq!(image.expect(".text").size, if branch.ends_with(".n") { 4 } else { 6 }, "{branch}");
        if branch == "bl" {
            assert!(starts_with_bl(&image), "{branch}");
        }
    }
}

#[test]
fn thumb_bl_to_an_untyped_global_label_stays_bl() {
    let Some(t) = setup() else { return };
    let caller =
        t.obj_for("caller", TARGET, &[], ".syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start: bl lab\n");
    let callee = t.obj_for("callee", TARGET, &[], ".syntax unified\n.thumb\n.globl lab\nlab: bx lr\n");
    assert!(starts_with_bl(&link(&t, &[&caller, &callee])));
}

#[test]
fn thumb_bl_through_a_defsym_alias_of_an_arm_function_becomes_blx() {
    let Some(t) = setup() else { return };
    let source = ".syntax unified\n.thumb\n.globl _start\n.thumb_func\n_start: bl rom_entry\n\
                  .section .text.rom,\"ax\"\n.arm\n.globl rom\n.type rom,%function\nrom: bx lr\n";
    let obj = t.obj_for("rom", TARGET, &[], source);
    assert!(!starts_with_bl(&link(&t, &["--defsym=rom_entry=rom", &obj])));
}

#[test]
fn literal_byte_loads_reach_an_odd_object_address() {
    let Some(t) = setup() else { return };
    for (state, instruction, pc) in [("arm", "ldrb", 8), ("thumb", "ldrb.w", 4)] {
        let thumb_func = if state == "thumb" { ".thumb_func\n" } else { "" };
        let source = format!(
            ".syntax unified\n.{state}\n.globl _start\n.type _start,%function\n{thumb_func}_start:\n \
             {instruction} r0, tbl\n nop\n.section .rodata,\"a\"\n.byte 1\n.globl tbl\n.type tbl,%object\ntbl: .byte 40\n"
        );
        let obj = t.obj_for("literal", TARGET, &[], &source);
        let image = link(&t, &[&obj]);
        let text = image.contents(image.expect(".text"));
        let field = if state == "arm" {
            u32::from_le_bytes(text[..4].try_into().unwrap())
        } else {
            u32::from(u16::from_le_bytes([text[2], text[3]]))
        };
        let delta = image.symbol("tbl") - (image.expect(".text").addr + pc);
        assert_eq!(u64::from(field & 0xfff), delta, "{state}");
    }
}
