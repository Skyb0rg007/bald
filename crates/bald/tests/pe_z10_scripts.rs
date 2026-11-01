//! GNU PE implicit scripts retain file order, search paths and diagnostics.
use bald_test_support_pe::pe::{P, bald, bald_as_lld_link, pe_section, run, run_err, tools};

#[test]
fn gnu_pe_expands_nested_input_and_group_scripts_and_library_wrappers() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.assemble(
        "entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: jmp answer\n",
    );
    let definition = t.assemble(
        "answer",
        "x86_64-windows-gnu",
        ".text\n.globl answer\nanswer: ret\n.data\n.long 42\n",
    );
    t.llvm_ar("libanswer.a", &[&definition]);
    std::fs::write(t.path("inner.ld"), "INPUT(-lanswer)\n").unwrap();
    std::fs::write(
        t.path("libwrapped.a"),
        "OUTPUT_FORMAT(pei-x86-64)\nGROUP ( inner.ld )\n",
    )
    .unwrap();
    for library in [false, true] {
        let exe = t.path("script.exe");
        let mut command = bald("entry", &exe);
        command
            .current_dir(t.dir.path())
            .arg("-L")
            .arg(t.dir.path())
            .arg(&entry);
        if library {
            command.arg("-lwrapped");
        } else {
            command.arg(t.path("libwrapped.a"));
        }
        run(&mut command);
        assert_eq!(pe_section(&exe, b".data").1[..4], 42u32.to_le_bytes());
    }
    std::fs::write(
        t.path("search.ld"),
        format!(
            "SEARCH_DIR(\"{}\")\nINCLUDE inner.ld\n",
            t.dir.path().to_string_lossy().replace('\\', "/")
        ),
    )
    .unwrap();
    run(bald("entry", &t.path("search.exe"))
        .current_dir(t.dir.path())
        .arg(&entry)
        .arg(t.path("search.ld")));
}

#[test]
fn implicit_script_errors_and_recursive_inputs_are_reported() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.assemble(
        "entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: ret\n",
    );
    for (source, expected) in [
        ("INPUT ( missing.o )", "cannot find missing.o"),
        ("GROUP (", "invalid linker script"),
        ("INPUT ( script.ld )", "recursive linker script"),
    ] {
        std::fs::write(t.path("script.ld"), source).unwrap();
        let error = run_err(
            bald("entry", &t.path("bad.exe"))
                .current_dir(t.dir.path())
                .arg(&entry)
                .arg(t.path("script.ld")),
        );
        assert!(error.contains(expected), "{error}");
    }
    std::fs::write(t.path("script.ld"), "INPUT ( entry.obj )").unwrap();
    let error = run_err(
        bald_as_lld_link(t.dir.path())
            .args(["/entry:entry", "/subsystem:console"])
            .arg(format!("/out:{}", t.path("bad-lld.exe").display()))
            .arg(&entry)
            .arg(t.path("script.ld")),
    );
    assert!(
        error.contains("neither a supported COFF object nor an archive"),
        "{error}"
    );
}

#[test]
fn script_unwind_terminator_follows_extracted_archive_frames() {
    if !tools() {
        return;
    }
    let t = P::new();
    let entry = t.assemble(
        "frames_entry",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: jmp answer\n.section .eh_frame,\"dr\"\n.long 1\n",
    );
    let end = t.assemble(
        "frames_end",
        "x86_64-windows-gnu",
        ".section .eh_frame,\"dr\"\n.long 0\n",
    );
    let member = t.assemble(
        "frames_member",
        "x86_64-windows-gnu",
        ".text\n.globl answer\nanswer: ret\n.section .eh_frame,\"dr\"\n.long 2\n",
    );
    t.llvm_ar("libframes.a", &[&member]);
    let script = t.path("frames.ld");
    std::fs::write(
        &script,
        "SECTIONS { .text : { *(.text) } .frames : { KEEP(*(.eh_frame)) } }",
    )
    .unwrap();
    let exe = t.path("frames.exe");
    run(bald("entry", &exe)
        .arg(&entry)
        .arg(t.path("libframes.a"))
        .arg(&end)
        .arg("-T")
        .arg(script));
    let bytes = pe_section(&exe, b".frames").1;
    assert_eq!(&bytes[..12], &[1, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0]);
}

#[test]
fn gnu_pe_insert_accepts_empty_default_output_statements() {
    if !tools() {
        return;
    }
    let t = P::new();
    let object = t.assemble(
        "empty-anchor",
        "x86_64-windows-gnu",
        ".text\n.globl entry\nentry: ret\n.section .mine,\"dr\"\n.long 42\n",
    );
    for anchor in [".debug_types", ".stab", ".edata", ".debug_info", ".reloc"] {
        for direction in ["BEFORE", "AFTER"] {
            let script = t.path("insert.ld");
            std::fs::write(
                &script,
                format!("SECTIONS {{ .added : {{ *(.mine) }} }} INSERT {direction} {anchor};"),
            )
            .unwrap();
            let image = t.path("insert.exe");
            run(bald("entry", &image).arg(&object).arg("-T").arg(&script));
            assert_eq!(pe_section(&image, b".added").1[..4], 42u32.to_le_bytes());
        }
    }
}

#[test]
fn script_repacking_keeps_zero_size_file_sorted_inputs() {
    if !tools() { return; }
    let t = P::new();
    let full = t.assemble("zfull", "x86_64-windows-gnu", ".text\n.globl entry\nentry: ret\n.section .tag,\"dw\"\n.byte 0x42\n");
    let empty = t.assemble("aempty", "x86_64-windows-gnu", ".section .tag,\"dw\"\n.globl marker\nmarker:\n");
    let script = t.path("order.ld");
    std::fs::write(&script, "SECTIONS { .text : { *(.text) } .data : { QUAD(marker) KEEP(SORT(*)(.tag)) } }").unwrap();
    let exe = t.path("order.exe");
    run(bald("entry", &exe).arg(&full).arg(&empty).arg("-T").arg(&script));
    let (rva, data) = pe_section(&exe, b".data");
    assert_eq!(u64::from_le_bytes(data[..8].try_into().unwrap()), 0x140000000 + u64::from(rva) + 8);
    assert_eq!(data[8], 0x42);
}
