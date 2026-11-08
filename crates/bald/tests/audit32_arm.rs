#![cfg(target_os = "linux")]
//! Round-32 deep pass over 32-bit ARM: interworking and range thunks (ARM,
//! Thumb-2, ARMv6-M, PIC, BE8, PLT and IFUNC targets), Cortex-A8 stubs,
//! attribute merging, EHABI index tables, TLS dialects, TARGET1/TARGET2,
//! CMSE veneers and Cortex-M firmware scripts. Expected behaviour is GNU
//! ld's (arm-linux-gnueabihf-ld 2.42) for the GNU personality.

use std::path::{Path, PathBuf};
use std::process::Command;

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;

fn have(tool: &str) -> bool {
    Command::new(tool).arg("--version").output().is_ok_and(|o| o.status.success())
}

fn bald_as(t: &TestDir, name: &str) -> PathBuf {
    let dir = t.path("bald-bin");
    std::fs::create_dir_all(&dir).unwrap();
    let link = dir.join(name);
    if !link.exists() {
        std::os::unix::fs::symlink(bald_executable(), &link).expect("symlink bald");
    }
    link
}

fn nm_value(image: &Path, name: &str) -> u64 {
    let out = Command::new("nm").arg(image).output().expect("run nm");
    String::from_utf8_lossy(&out.stdout)
        .lines()
        .find_map(|l| {
            let f: Vec<&str> = l.split_whitespace().collect();
            (f.len() == 3 && f[2] == name).then(|| u64::from_str_radix(f[0], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("{name} missing from {}", image.display()))
}

/// Severity: wrong-output. Input: realistic-asm (what `gcc -mthumb
/// -funwind-tables` emits for a function with an unwind entry next to one
/// built without unwind tables, e.g. a hand-written or `-fno-unwind-tables`
/// object) linked with a bare-metal script that keeps the unwind index in
/// the code output section (`.text : { *(.text .text.*) __exidx_start = .;
/// *(.ARM.exidx*) __exidx_end = .; }`, as firmware scripts that pack all
/// read-only contents into one flash section do).
///
/// GNU ld (2.42) completes an index kept in `.text` exactly as one in its
/// own output section: code no input describes gets an `EXIDX_CANTUNWIND`
/// entry, so `plain` (and what follows) is marked "cannot unwind" and the
/// table is 16 bytes (`_start` -> inline ops, `plain` -> CANTUNWIND). bald
/// reserves no room for added entries when the table shares an executable
/// output section (in `.rodata` or its own section it does), so it writes
/// only `_start`'s entry: `__exidx_end - __exidx_start` is 8 and the
/// unwinder (`__gnu_Unwind_Find_exidx` searching [__exidx_start,
/// __exidx_end)) applies `_start`'s pop sequence to `plain` and everything
/// after it, producing a corrupt backtrace instead of stopping. The same
/// happens with `--gc-sections` (the CANTUNWIND covering the personality
/// stubs is dropped).
#[test]
fn gnu_unwind_index_inside_the_text_output_section_gets_its_cantunwind_entries() {
    if !(have("arm-linux-gnueabihf-as") && have("arm-linux-gnueabihf-objcopy") && have("nm")) {
        eprintln!("skipping: needs arm-linux-gnueabihf-as, arm-linux-gnueabihf-objcopy and nm");
        return;
    }
    let t = TestDir::new();
    let src = t.path("m.s");
    std::fs::write(
        &src,
        "\t.syntax unified\n\t.thumb\n\
         \t.section .text._start,\"ax\",%progbits\n\t.globl _start\n\t.type _start,%function\n\t.thumb_func\n\
         _start:\t.fnstart\n\t.save {r4, lr}\n\tpush {r4, lr}\n\tbl plain\n\tpop {r4, pc}\n\t.fnend\n\
         \t.size _start, .-_start\n\
         \t.section .text.plain,\"ax\",%progbits\n\t.globl plain\n\t.type plain,%function\n\t.thumb_func\n\
         plain:\tadds r0, r0, #1\n\tbx lr\n\t.size plain, .-plain\n\
         \t.globl __aeabi_unwind_cpp_pr0\n\t.type __aeabi_unwind_cpp_pr0,%function\n\t.thumb_func\n\
         __aeabi_unwind_cpp_pr0:\tbx lr\n",
    )
    .unwrap();
    let obj = t.path("m.o");
    let out = Command::new("arm-linux-gnueabihf-as").arg(&src).arg("-o").arg(&obj).output().expect("run as");
    assert!(out.status.success(), "as: {}", String::from_utf8_lossy(&out.stderr));
    std::fs::write(
        t.path("t.ld"),
        "ENTRY(_start)\nSECTIONS\n{\n  . = 0x8000;\n  .text :\n  {\n    *(.text .text.*)\n    . = ALIGN(4);\n    \
         __exidx_start = .;\n    *(.ARM.exidx*)\n    __exidx_end = .;\n  }\n}\n",
    )
    .unwrap();
    let ld = bald_as(&t, "arm-linux-gnueabihf-ld");
    let image = t.path("image");
    let out = Command::new(&ld)
        .env("BALD_CACHE", "0")
        .current_dir(t.path(""))
        .args(["-T", "t.ld", "m.o", "-o", "image"])
        .output()
        .expect("run bald");
    assert!(out.status.success(), "bald: {}", String::from_utf8_lossy(&out.stderr));
    let raw = t.path("text.bin");
    let out = Command::new("arm-linux-gnueabihf-objcopy")
        .args(["-O", "binary", "--only-section=.text"])
        .arg(&image)
        .arg(&raw)
        .output()
        .expect("run objcopy");
    assert!(out.status.success(), "objcopy: {}", String::from_utf8_lossy(&out.stderr));
    let text = std::fs::read(&raw).unwrap();
    let (start, end, plain) =
        (nm_value(&image, "__exidx_start"), nm_value(&image, "__exidx_end"), nm_value(&image, "plain") & !1);
    let base = 0x8000;
    let mut entries = Vec::new();
    let mut at = start;
    while at + 8 <= end {
        let off = (at - base) as usize;
        let word0 = u32::from_le_bytes(text[off..off + 4].try_into().unwrap());
        let word1 = u32::from_le_bytes(text[off + 4..off + 8].try_into().unwrap());
        let displacement = (((word0 & 0x7fff_ffff) << 1) as i32 >> 1) as i64;
        entries.push(((at as i64 + displacement) as u64, word1));
        at += 8;
    }
    let covering = entries.iter().filter(|(function, _)| *function <= plain).max_by_key(|(function, _)| *function);
    assert_eq!(
        covering.map(|&(_, word)| word),
        Some(1),
        "`plain` has no unwind entry, so the index GNU ld writes inside `.text` marks it EXIDX_CANTUNWIND \
         (table of 16 bytes); bald's table is {} bytes, entries (function, word) {entries:x?}, so `plain` \
         is unwound with `_start`'s ops",
        end - start
    );
}
