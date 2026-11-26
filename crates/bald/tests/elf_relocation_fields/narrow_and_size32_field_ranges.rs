#![cfg(target_os = "linux")]
//! The accepted ranges of i386 `R_386_8`/`R_386_16` and x86-64
//! `R_X86_64_SIZE32` fields under each personality, beside GNU ld 2.44 and
//! LLD.

use bald_test_support_host_tools::asm_links::AsmLinks;
use bald_test_support_host_tools::elf_image::Image;

/// Link `args` into `out` with each personality's reference and bald,
/// requiring success for GNU ld's personality when `gnu`, for LLD's when
/// `lld`, then `check` each linked `.data`.
fn each_linker(t: &AsmLinks, args: &[&str], gnu: bool, lld: bool, check: impl Fn(&[u8])) {
    let [[gnu_ld, bald], [lld_ld, bald_lld]] = t.pairs();
    for (linker, expected) in [(gnu_ld, gnu), (bald, gnu), (lld_ld, lld), (bald_lld, lld)] {
        let result = t.link(&linker, args);
        let stderr = String::from_utf8_lossy(&result.stderr);
        assert_eq!(result.status.success(), expected, "{} {args:?}:\n{stderr}", linker.display());
        if expected {
            let image = Image::read(&t.path("out"));
            check(image.contents(image.expect(".data")));
        }
    }
}

/// GNU ld accepts an `R_386_8`/`R_386_16` value down to -2^width, wrapping
/// it as an unsigned field would; LLD rejects values below the signed range.
#[test]
fn i386_narrow_fields_accept_gnu_unsigned_wraps() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    let object = t.obj_for("narrow", "i386-linux-gnu", &[], ".globl _start\n_start: ret\n.data\n.byte X8\n.word X16\n");
    for (value, symbol) in [(-256i64, "X8"), (-129, "X8"), (-65536, "X16"), (-32769, "X16")] {
        let (offset, width) = if symbol == "X8" { (0, 1) } else { (1, 2) };
        let defsym = format!("{symbol}={value}");
        let args = ["-m", "elf_i386", "--defsym", "X8=0", "--defsym", "X16=0", "--defsym", &defsym, &object];
        let expected = (value.rem_euclid(1 << (width * 8)) as u32).to_le_bytes();
        each_linker(&t, &args, true, false, |data| assert_eq!(data[offset..offset + width], expected[..width]));
    }
}

/// GNU ld accepts a `R_X86_64_SIZE32` size above 2^31 that fits 32 unsigned
/// bits and rejects a negative size plus addend; LLD does the opposite.
#[test]
fn size32_ranges_follow_each_personality() {
    let Some(t) = AsmLinks::ready(&["clang"], true) else { return };
    for (name, size, addend, gnu, lld) in
        [("large", 0x9000_0000i64, 0i64, true, false), ("negative", 4, -20, false, true)]
    {
        let object = t.obj(
            name,
            &format!(".globl _start\n_start: ret\n.data\n.long item@SIZE{addend:+}\n.globl item\nitem: .long 0\n.size item,{size}\n"),
        );
        let expected = ((size + addend) as u32).to_le_bytes();
        each_linker(&t, &[&object], gnu, lld, |data| assert_eq!(data[..4], expected, "{name}"));
    }
}
