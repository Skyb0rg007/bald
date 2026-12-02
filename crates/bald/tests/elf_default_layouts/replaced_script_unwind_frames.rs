#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::{
    bald_bfd_executable,
    elf_core::TestDir,
    elf_tools::{read_at_va, readelf_stdout},
};
use std::path::Path;
use std::process::Command;

// A zero-entry lookup table is harmless even when the linker discarded all
// unwind records. GNU may omit it; Bald may retain the empty header.
fn frame_header_entries(image: &Path) -> Option<u32> {
    let sections = readelf_stdout(&["-SW"], image);
    let row = sections.lines().find(|line| line.split_whitespace().any(|field| field == ".eh_frame_hdr"))?;
    let fields: Vec<&str> = row.split(']').nth(1).unwrap().split_whitespace().collect();
    let address = u64::from_str_radix(fields[2], 16).unwrap();
    let size = usize::from_str_radix(fields[4], 16).unwrap();
    let bytes = read_at_va(image, address, size);
    assert!(bytes.len() >= 12, "truncated unwind header: {bytes:x?}");
    assert_eq!(&bytes[..4], &[1, 0x1b, 3, 0x3b], "unexpected unwind header encoding");
    let count = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
    assert_eq!(bytes.len(), 12 + count as usize * 8, "unwind search table size");
    Some(count)
}

#[test]
fn replacing_gnu_script_must_keep_unwind_before_gc_edges_fire() {
    let t = TestDir::new();
    let source = t.path("frames.s");
    // GNU still follows live-function LSDA edges and CIE personality roots
    // when it sweeps the unwind input. Match both behaviors.
    std::fs::write(&source, ".section .text.start,\"ax\"\n.globl _start\n_start:\n.cfi_startproc\n.cfi_personality 0x1b, personality\n.cfi_lsda 0x1b, exception_table\nret\n.cfi_endproc\n.section .text.dead,\"ax\"\ndead:\n.cfi_startproc\nret\n.cfi_endproc\n.section .text.personality,\"ax\"\npersonality: ret\n.section .text.dependency,\"ax\"\ndependency: ret\n.section .gcc_except_table,\"a\"\nexception_table: .quad dependency\n").unwrap();
    let object = t.path("frames.o");
    assert!(Command::new("as").arg(&source).arg("-o").arg(&object).status().unwrap().success());
    let script = t.path("frames.ld");
    for (body, keep) in
        [("", false), (".eh_frame : { *(.eh_frame) }", false), (".eh_frame : { KEEP(*(.eh_frame)) }", true)]
    {
        std::fs::write(&script, format!("ENTRY(_start) SECTIONS {{ . = 0x10000; .text : {{ *(.text*) }} {body} }}"))
            .unwrap();
        for linker in [std::path::PathBuf::from("ld"), bald_bfd_executable()] {
            for cache in ["0", "cache"] {
                for _ in 0..2 {
                    let image = t.path("out");
                    let out = Command::new(&linker)
                        .env("BALD_CACHE", if cache == "0" { std::path::PathBuf::from("0") } else { t.path("cache") })
                        .args(["--gc-sections", "--eh-frame-hdr", "-T"])
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&image)
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{linker:?}: {out:?}");
                    let sections = readelf_stdout(&["-SW"], &image);
                    assert_eq!(sections.contains(" .eh_frame "), keep, "{linker:?}: {sections}");
                    let symbols = readelf_stdout(&["-sW"], &image);
                    assert!(symbols.contains(" personality"), "{linker:?}: {symbols}");
                    assert!(symbols.contains(" dependency"), "{linker:?}: {symbols}");
                    if keep {
                        assert_eq!(frame_header_entries(&image), Some(1), "{linker:?}: {sections}");
                    } else {
                        assert!(frame_header_entries(&image).is_none_or(|count| count == 0), "{linker:?}: {sections}");
                    }
                }
            }
        }
    }
    // An ordinary undefined-symbol root can retain the table without KEEP.
    let rooted = t.path("rooted.o");
    assert!(
        Command::new("objcopy")
            .arg("--add-symbol=frame_root=.eh_frame:0,global")
            .arg(&object)
            .arg(&rooted)
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(
        &script,
        "ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text*) } .eh_frame : { *(.eh_frame) } }",
    )
    .unwrap();
    for linker in [std::path::PathBuf::from("ld"), bald_bfd_executable()] {
        let image = t.path("rooted");
        let out = Command::new(linker)
            .env("BALD_CACHE", "0")
            .args(["--gc-sections", "--undefined=frame_root", "-T"])
            .arg(&script)
            .arg(&rooted)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
        assert!(readelf_stdout(&["-SW"], &image).contains(" .eh_frame "));
    }
    // Default GNU scripts, INSERT augmentations and LLD mode retain unwind.
    std::fs::write(&script, "SECTIONS { . = 0x10000; .text : { *(.text*) } }").unwrap();
    let insert = t.path("insert.ld");
    std::fs::write(&insert, "SECTIONS { .marker : { BYTE(0) } } INSERT AFTER .text;").unwrap();
    let script_arg = script.to_str().unwrap();
    let insert_arg = insert.to_str().unwrap();
    for flags in [
        vec!["--gc-sections"],
        vec!["-T", script_arg],
        vec!["-flavor", "gnu", "--gc-sections", "-T", script_arg],
        vec!["--gc-sections", "-T", insert_arg],
    ] {
        let image = t.path("retained");
        let out = Command::new(bald_bfd_executable())
            .env("BALD_CACHE", "0")
            .args(&flags)
            .arg("--eh-frame-hdr")
            .arg(&object)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flags:?}: {out:?}");
        assert!(readelf_stdout(&["-SW"], &image).contains(" .eh_frame "), "{flags:?}");
        assert!(frame_header_entries(&image).is_some_and(|count| count > 0), "{flags:?}");
    }
    std::fs::write(
        &script,
        "ENTRY(_start) MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 0x10 } SECTIONS { .text : { *(.text*) } > rom }",
    )
    .unwrap();
    let out = Command::new(bald_bfd_executable())
        .args(["--gc-sections", "-T"])
        .arg(&script)
        .arg(&object)
        .arg("-o")
        .arg(t.path("firmware"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
