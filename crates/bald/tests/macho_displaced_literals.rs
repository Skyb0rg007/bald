//! Local labels can address another literal atom through a relocation addend.
use bald_test_support_base::bald_executable;
use bald_test_support_macho::image::{le32, le64, read_at_vmaddr, section, segments};
use bald_test_support_macho::macho::{Md, assert_success, have_tools, sym_addr};
use std::path::{Path, PathBuf};
use std::process::Command;

fn link(t: &Md, object: &Path, cache: bool) -> (PathBuf, String) {
    let dir = t.path(if cache { "cached" } else { "fresh" });
    std::fs::create_dir_all(&dir).unwrap();
    let image = dir.join("app");
    let out = Command::new(bald_executable())
        .args([
            "--no-fork",
            "--stats",
            "--incremental",
            "-arch",
            "arm64",
            "-static",
            "-platform_version",
            "macos",
            "11",
            "11",
            "-dead_strip",
            "-e",
            "_main",
            "-o",
        ])
        .arg(&image)
        .arg(object)
        .env(
            "BALD_CACHE",
            if cache { t.path("cache") } else { "0".into() },
        )
        .output()
        .unwrap();
    assert_success(&out, "dead-strip displaced literal");
    (image, String::from_utf8_lossy(&out.stderr).into_owned())
}

fn pointer_target(image: &Path) -> Vec<u8> {
    let data = std::fs::read(image).unwrap();
    let ptr = sym_addr(image, "_ptr");
    let value = read_at_vmaddr(&data, ptr, 8).unwrap();
    read_at_vmaddr(&data, le64(&value, 0), 4).expect("pointer targets a discarded atom")
}

fn pointer_source(offset: i64) -> String {
    format!(
        ".text\n.globl _main\n_main:\n adrp x0,_ptr@PAGE\n ldr x0,[x0,_ptr@PAGEOFF]\n ldrb w0,[x0]\n ret\n\
         .cstring\nl_base: .asciz \"abc\"\n.asciz \"XYZ\"\n.asciz \"def\"\n\
         .data\n.globl _ptr\n_ptr: .quad l_base+{offset}\n.subsections_via_symbols\n"
    )
}

#[test]
fn implicit_pointer_addends_keep_the_literal_they_address() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("pointer.s", &pointer_source(4));
    let (image, _) = link(&t, &object, false);
    assert_eq!(pointer_target(&image), b"XYZ\0");
}

#[test]
fn edited_implicit_addends_invalidate_retained_liveness() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("pointer.s", &pointer_source(4));
    let (image, _) = link(&t, &object, true);
    assert_eq!(pointer_target(&image), b"XYZ\0");
    t.cc("pointer.s", &pointer_source(8));
    let (image, stats) = link(&t, &object, true);
    assert_eq!(pointer_target(&image), b"def\0", "{stats}");
    let (fresh, _) = link(&t, &object, false);
    assert!(
        std::fs::read(image).unwrap() == std::fs::read(fresh).unwrap(),
        "cached image differs from a scratch link"
    );
    let (image, _) = link(&t, &object, true);
    assert_eq!(pointer_target(&image), b"def\0");
}

#[test]
fn negative_explicit_addends_keep_earlier_literal_atoms() {
    if !have_tools() {
        return;
    }
    let t = Md::new();
    let object = t.cc("negative.s", ".text\n.globl _main\n_main:\n adrp x0,l_base+4@PAGE\n add x0,x0,l_base+4@PAGEOFF\n ldrb w0,[x0]\n ret\n.cstring\n.asciz \"XYZ\"\nl_base: .asciz \"abc\"\n.asciz \"def\"\n.subsections_via_symbols\n");
    // Older LLVM assemblers fail to mask a negative ADDEND's 24-bit value.
    // Start with their valid +4 record and change only that signed field.
    let mut data = std::fs::read(&object).unwrap();
    let mut changed = 0;
    for segment in segments(&data) {
        for s in segment.sections {
            for i in 0..s.nreloc as usize {
                let at = s.reloff as usize + i * 8 + 4;
                let info = le32(&data, at);
                if info >> 28 == 10 {
                    data[at..at + 4]
                        .copy_from_slice(&((info & 0xff00_0000) | 0x00ff_fffc).to_le_bytes());
                    changed += 1;
                }
            }
        }
    }
    assert_eq!(changed, 2);
    std::fs::write(&object, data).unwrap();
    let (image, _) = link(&t, &object, false);
    let data = std::fs::read(image).unwrap();
    let text = section(&data, "__text").unwrap();
    let at = text.file_offset as usize;
    let adrp = le32(&data, at);
    let pages = bald_aarch64_encoding::adr_immediate(adrp) << 12;
    let address = (text.address & !0xfff).wrapping_add_signed(pages)
        + u64::from((le32(&data, at + 4) >> 10) & 0xfff);
    assert_eq!(
        read_at_vmaddr(&data, address, 4).as_deref(),
        Some(&b"XYZ\0"[..])
    );
}
