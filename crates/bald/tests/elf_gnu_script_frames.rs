#![cfg(all(target_os = "linux", target_arch = "x86_64"))]
use bald_test_support_base::{bald_executable, elf_core::TestDir, elf_tools::readelf_stdout};
use std::process::Command;

#[test]
fn replacing_gnu_script_must_keep_unwind_before_gc_edges_fire() {
    let t = TestDir::new();
    let source = t.path("frames.s");
    // GNU still follows live-function LSDA edges and CIE personality roots
    // when it sweeps the unwind input. Match both behaviors.
    std::fs::write(&source, ".section .text.start,\"ax\"\n.globl _start\n_start:\n.cfi_startproc\n.cfi_personality 0x1b, personality\n.cfi_lsda 0x1b, exception_table\nret\n.cfi_endproc\n.section .text.dead,\"ax\"\ndead:\n.cfi_startproc\nret\n.cfi_endproc\n.section .text.personality,\"ax\"\npersonality: ret\n.section .text.dependency,\"ax\"\ndependency: ret\n.section .gcc_except_table,\"a\"\nexception_table: .quad dependency\n").unwrap();
    let object = t.path("frames.o");
    assert!(
        Command::new("as")
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .status()
            .unwrap()
            .success()
    );
    let script = t.path("frames.ld");
    for (body, keep) in [
        ("", false),
        (".eh_frame : { *(.eh_frame) }", false),
        (".eh_frame : { KEEP(*(.eh_frame)) }", true),
    ] {
        std::fs::write(
            &script,
            format!("ENTRY(_start) SECTIONS {{ . = 0x10000; .text : {{ *(.text*) }} {body} }}"),
        )
        .unwrap();
        for linker in [std::path::PathBuf::from("ld"), bald_executable()] {
            for cache in ["0", "cache"] {
                for _ in 0..2 {
                    let image = t.path("out");
                    let out = Command::new(&linker)
                        .env(
                            "BALD_CACHE",
                            if cache == "0" {
                                std::path::PathBuf::from("0")
                            } else {
                                t.path("cache")
                            },
                        )
                        .args(["--gc-sections", "--eh-frame-hdr", "-T"])
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&image)
                        .output()
                        .unwrap();
                    assert!(out.status.success(), "{linker:?}: {out:?}");
                    let sections = readelf_stdout(&["-SW"], &image);
                    assert_eq!(
                        sections.contains(" .eh_frame "),
                        keep,
                        "{linker:?}: {sections}"
                    );
                    let symbols = readelf_stdout(&["-sW"], &image);
                    assert!(symbols.contains(" personality"), "{linker:?}: {symbols}");
                    assert!(symbols.contains(" dependency"), "{linker:?}: {symbols}");
                    if !keep {
                        assert!(!sections.contains(" .eh_frame_hdr "), "{sections}");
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
    std::fs::write(&script, "ENTRY(_start) SECTIONS { . = 0x10000; .text : { *(.text*) } .eh_frame : { *(.eh_frame) } }").unwrap();
    for linker in [std::path::PathBuf::from("ld"), bald_executable()] {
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
    std::fs::write(
        &insert,
        "SECTIONS { .marker : { BYTE(0) } } INSERT AFTER .text;",
    )
    .unwrap();
    let script_arg = script.to_str().unwrap();
    let insert_arg = insert.to_str().unwrap();
    for flags in [
        vec!["--gc-sections"],
        vec!["-T", script_arg],
        vec!["-flavor", "gnu", "--gc-sections", "-T", script_arg],
        vec!["--gc-sections", "-T", insert_arg],
    ] {
        let image = t.path("retained");
        let out = Command::new(bald_executable())
            .env("BALD_CACHE", "0")
            .args(&flags)
            .arg("--eh-frame-hdr")
            .arg(&object)
            .arg("-o")
            .arg(&image)
            .output()
            .unwrap();
        assert!(out.status.success(), "{flags:?}: {out:?}");
        assert!(
            readelf_stdout(&["-SW"], &image).contains(" .eh_frame "),
            "{flags:?}"
        );
    }
    std::fs::write(&script, "ENTRY(_start) MEMORY { rom (rx) : ORIGIN = 0x10000, LENGTH = 0x10 } SECTIONS { .text : { *(.text*) } > rom }").unwrap();
    let out = Command::new(bald_executable())
        .args(["--gc-sections", "-T"])
        .arg(&script)
        .arg(&object)
        .arg("-o")
        .arg(t.path("firmware"))
        .output()
        .unwrap();
    assert!(out.status.success(), "{out:?}");
}
