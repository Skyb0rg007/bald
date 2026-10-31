#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::sym_addr_opt;
use std::process::Command;

#[test]
fn insert_preserves_default_input_sorting() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("sort.s", ".globl _start,z,a\n.text\n_start: ret\n.section .data.z,\"aw\"\nz: .byte 1\n.section .data.a,\"aw\"\na: .byte 2\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(
        &script,
        "SECTIONS { .ins : { BYTE(3) } } INSERT AFTER .text;",
    )
    .unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .arg("--sort-section=name")
            .arg("-T")
            .arg(script)
            .arg(object)
            .arg("-o")
            .arg(&image),
        "link sorted INSERT",
    );
    assert!(sym_addr_opt(&image, "a").unwrap() < sym_addr_opt(&image, "z").unwrap());
}

#[test]
fn lld_partial_insert_defsym_keeps_argument_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "partial.s",
        ".text\n.globl _start,b\n_start: ret\nb: ret\n",
        &[],
    );
    let script = t.path("insert.ld");
    std::fs::write(
        &script,
        "SECTIONS { .ins : { a = .; LONG(1) } } INSERT AFTER .text;",
    )
    .unwrap();
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let image = t.path("image");
    for before in [true, false] {
        let mut cmd = Command::new(&linker);
        cmd.arg("-r");
        if before {
            cmd.args(["--defsym", "a=b"]);
        }
        cmd.arg("-T").arg(&script);
        if !before {
            cmd.args(["--defsym", "a=b"]);
        }
        output_ok(
            cmd.arg(&object).arg("-o").arg(&image),
            "partial INSERT order",
        );
        assert_eq!(
            sym_addr_opt(&image, "a").unwrap(),
            if before { 0 } else { 1 }
        );
    }
}

#[test]
fn lld_writable_insert_preceding_relro_stays_writable() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("write.s", ".text\n.globl _start\n_start: movb $7, value(%rip)\nmov $60,%eax\nxor %edi,%edi\nsyscall\n.section .insert,\"aw\"\nvalue: .byte 0\n.section .data.rel.ro,\"aw\"\n.quad _start\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(
        &script,
        "SECTIONS { .ins : { *(.insert) } } INSERT AFTER .eh_frame;",
    )
    .unwrap();
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(linker)
            .arg("-T")
            .arg(script)
            .arg(object)
            .arg("-o")
            .arg(&image),
        "link writable INSERT",
    );
    let value = sym_addr_opt(&image, "value").unwrap();
    let bytes = std::fs::read(&image).unwrap();
    let word = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
    let phoff = word(32) as usize;
    let phsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
    let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
    let relro = (0..phnum)
        .map(|i| phoff + i * phsize)
        .find(|&at| u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 0x6474e552)
        .unwrap();
    assert!(value / 4096 < word(relro + 16) / 4096);
    output_ok(&mut Command::new(image), "write before RELRO");
}

#[test]
fn gnu_insert_keeps_remaining_data_protected() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("relro.s", ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.byte 1\n.section .tdata,\"awT\",@progbits\n.quad 2\n.section .init_array,\"aw\",@init_array\n.quad _start\n.section .fini_array,\"aw\",@fini_array\n.quad _start\n.section .data.rel.ro,\"aw\"\n.quad _start\n.section .myro,\"a\"\n.byte 3\n.section .mybs,\"aw\",@nobits\n.zero 8\n", &[]);
    let script = t.path("insert.ld");
    let image = t.path("image");
    for text in [
        "SECTIONS { .ins : { ro_insert = .; *(.myro) } } INSERT BEFORE .tdata;",
        "SECTIONS { .init_array : { *(.init_array) } } INSERT BEFORE .rodata;",
        "SECTIONS { .ins : { *(.mybs) } } INSERT AFTER .init_array;",
    ] {
        std::fs::write(&script, text).unwrap();
        output_ok(
            Command::new(bald_executable())
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "GNU INSERT RELRO",
        );
        if text.contains("BEFORE .tdata") {
            let address = sym_addr_opt(&image, "ro_insert").unwrap();
            let bytes = std::fs::read(&image).unwrap();
            let word = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
            let phoff = word(32) as usize;
            let phsize = u16::from_le_bytes(bytes[54..56].try_into().unwrap()) as usize;
            let phnum = u16::from_le_bytes(bytes[56..58].try_into().unwrap()) as usize;
            let load = (0..phnum)
                .map(|i| phoff + i * phsize)
                .find(|&at| {
                    u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) == 1
                        && (word(at + 16)..word(at + 16) + word(at + 40)).contains(&address)
                })
                .unwrap();
            assert_eq!(
                u32::from_le_bytes(bytes[load + 4..load + 8].try_into().unwrap()) & 2,
                0
            );
        }
        let headers = bald_test_support_base::elf_tools::readelf_stdout(&["-lW"], &image);
        let row = headers
            .lines()
            .find(|line| line.trim_start().starts_with("GNU_RELRO"))
            .unwrap();
        let words: Vec<_> = row.split_whitespace().collect();
        let start = u64::from_str_radix(words[2].trim_start_matches("0x"), 16).unwrap();
        let size = u64::from_str_radix(words[5].trim_start_matches("0x"), 16).unwrap();
        let address = bald_test_support_base::elf_tools::readelf_stdout(&["-SW"], &image);
        let row = address
            .lines()
            .find(|line| line.split_whitespace().any(|s| s == ".data.rel.ro"))
            .unwrap();
        let words: Vec<_> = row.split_whitespace().collect();
        let at = words.iter().position(|s| *s == ".data.rel.ro").unwrap();
        let address = u64::from_str_radix(words[at + 2], 16).unwrap();
        assert!(
            (start..start + size).contains(&address),
            "{text}: {headers}"
        );
    }
}

#[test]
fn gnu_trailing_insert_assignments_and_dot_definitions_follow_argument_order() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("defs.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let script = t.path("script.ld");
    let image = t.path("image");
    std::fs::write(
        &script,
        "SECTIONS { .ins : { LONG(a) } } INSERT AFTER .text; a = 7;",
    )
    .unwrap();
    for before in [true, false] {
        let mut cmd = Command::new(bald_executable());
        if before {
            cmd.args(["--defsym", "a=16"]);
        }
        cmd.arg("-T").arg(&script);
        if !before {
            cmd.args(["--defsym", "a=16"]);
        }
        output_ok(
            cmd.arg(&object).arg("-o").arg(&image),
            "GNU trailing INSERT definition",
        );
        assert_eq!(sym_addr_opt(&image, "a"), Some(16));
    }
    std::fs::write(&script, "SECTIONS { .text 0x400000 : { *(.text) } }").unwrap();
    output_ok(
        Command::new(bald_executable())
            .args(["--defsym", "v=.+_start"])
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "GNU leading dot definition",
    );
    assert_eq!(sym_addr_opt(&image, "v"), Some(0x400000));
    for (expr, expected) in [("v=.", 0x400001), ("v=ALIGN(32)", 0x400020)] {
        output_ok(
            Command::new(bald_executable())
                .arg("-T")
                .arg(&script)
                .args(["--defsym", expr])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "GNU positional dot definition",
        );
        assert_eq!(sym_addr_opt(&image, "v"), Some(expected));
    }
}

#[test]
fn lld_full_layout_resolves_later_insert_anchors() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("anchor.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let linker = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
    let full = t.path("full.ld");
    let first = t.path("first.ld");
    let last = t.path("last.ld");
    std::fs::write(&full, "SECTIONS { .text 0x400000 : { *(.text) } }").unwrap();
    std::fs::write(
        &first,
        "SECTIONS { .bar : { bar = .; BYTE(2) } } INSERT AFTER .foo;",
    )
    .unwrap();
    std::fs::write(
        &last,
        "SECTIONS { .foo : { foo = .; BYTE(1) } } INSERT AFTER .text;",
    )
    .unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(&linker)
            .arg("-T")
            .arg(&full)
            .arg("-T")
            .arg(&first)
            .arg("-T")
            .arg(&last)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "forward INSERT anchor",
    );
    assert!(sym_addr_opt(&image, "bar").unwrap() > sym_addr_opt(&image, "foo").unwrap());
}

#[test]
fn gnu_default_bounds_follow_insert_dot_statements() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "bounds.s",
        ".text\n.globl _start\n_start: ret\n.data\n.byte 1\n.bss\n.zero 8\n",
        &[],
    );
    let script = t.path("script.ld");
    let image = t.path("image");
    for (anchor, bound) in [(".data", "_edata"), (".bss", "_end")] {
        std::fs::write(&script,format!("SECTIONS {{ .ins : {{ BYTE(1) }} . = ALIGN(0x1000); after = .; }} INSERT AFTER {anchor};")).unwrap();
        output_ok(
            Command::new(bald_executable())
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "GNU INSERT bounds",
        );
        assert_eq!(sym_addr_opt(&image, bound), sym_addr_opt(&image, "after"));
    }
}

#[test]
fn insert_keeps_default_constructor_priorities() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("priorities.s", ".globl _start,early,late,normal\n.text\n_start: ret\n.section .init_array.300,\"aw\",@init_array\nlate: .quad _start\n.section .init_array,\"aw\",@init_array\nnormal: .quad _start\n.section .init_array.101,\"aw\",@init_array\nearly: .quad _start\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(
        &script,
        "SECTIONS { .ins : { BYTE(3) } } INSERT AFTER .data;",
    )
    .unwrap();
    let image = t.path("image");
    for lld in [false, true] {
        let linker = t.path(if lld { "ld.lld" } else { "ld" });
        std::os::unix::fs::symlink(bald_executable(), &linker).unwrap();
        output_ok(
            Command::new(linker)
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "INSERT priority link",
        );
        assert!(sym_addr_opt(&image, "early").unwrap() < sym_addr_opt(&image, "late").unwrap());
        assert!(sym_addr_opt(&image, "late").unwrap() < sym_addr_opt(&image, "normal").unwrap());
    }
}

#[test]
fn insert_relocatable_orphans_use_default_script_names() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("orphans.s", ".text\nnop\n.section .text.hot,\"ax\"\nret\n.section .rodata.k,\"a\"\n.byte 1\n.data\n.quad 3\n.bss\n.zero 4\n.section .foo,\"aw\"\n.quad 1\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(
        &script,
        "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .data;",
    )
    .unwrap();
    for policy in ["--unique", "--orphan-handling=discard"] {
        let mut reports = Vec::new();
        for linker in [std::path::PathBuf::from("ld"), bald_executable()] {
            let image = t.path("image.o");
            output_ok(
                Command::new(linker)
                    .args(["-r", policy])
                    .arg("-T")
                    .arg(&script)
                    .arg(&object)
                    .arg(&object)
                    .arg("-o")
                    .arg(&image),
                "INSERT orphan link",
            );
            let result = Command::new("readelf")
                .arg("-SW")
                .arg(image)
                .output()
                .unwrap();
            let text = String::from_utf8(result.stdout).unwrap();
            reports.push(
                [".text", ".data", ".bss", ".text.hot", ".rodata.k", ".foo"].map(|name| {
                    text.lines()
                        .filter(|line| line.split_whitespace().any(|word| word == name))
                        .count()
                }),
            );
        }
        assert_eq!(reports[0], reports[1], "{policy}");
    }
}

