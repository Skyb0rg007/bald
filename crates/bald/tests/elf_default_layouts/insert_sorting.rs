#![cfg(target_os = "linux")]
use bald_test_support_base::bald_bfd_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::sym_addr_opt;
use bald_test_support_elf::elf_script::system_ld;
use std::process::Command;

#[test]
fn insert_preserves_default_input_sorting() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("sort.s", ".globl _start,z,a\n.text\n_start: ret\n.section .data.z,\"aw\"\nz: .byte 1\n.section .data.a,\"aw\"\na: .byte 2\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(&script, "SECTIONS { .ins : { BYTE(3) } } INSERT AFTER .text;").unwrap();
    let image = t.path("image");
    output_ok(
        Command::new(bald_bfd_executable())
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
    let object = t.obj("partial.s", ".text\n.globl _start,b\n_start: ret\nb: ret\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(&script, "SECTIONS { .ins : { a = .; LONG(1) } } INSERT AFTER .text;").unwrap();
    let linker = t.path("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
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
        output_ok(cmd.arg(&object).arg("-o").arg(&image), "partial INSERT order");
        assert_eq!(sym_addr_opt(&image, "a").unwrap(), if before { 0 } else { 1 });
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
    std::fs::write(&script, "SECTIONS { .ins : { *(.insert) } } INSERT AFTER .eh_frame;").unwrap();
    let linker = t.path("ld.lld");
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    let image = t.path("image");
    output_ok(Command::new(linker).arg("-T").arg(script).arg(object).arg("-o").arg(&image), "link writable INSERT");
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
            Command::new(bald_bfd_executable()).arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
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
            assert_eq!(u32::from_le_bytes(bytes[load + 4..load + 8].try_into().unwrap()) & 2, 0);
        }
        let headers = bald_test_support_base::elf_tools::readelf_stdout(&["-lW"], &image);
        let row = headers.lines().find(|line| line.trim_start().starts_with("GNU_RELRO")).unwrap();
        let words: Vec<_> = row.split_whitespace().collect();
        let start = u64::from_str_radix(words[2].trim_start_matches("0x"), 16).unwrap();
        let size = u64::from_str_radix(words[5].trim_start_matches("0x"), 16).unwrap();
        let address = bald_test_support_base::elf_tools::readelf_stdout(&["-SW"], &image);
        let row = address.lines().find(|line| line.split_whitespace().any(|s| s == ".data.rel.ro")).unwrap();
        let words: Vec<_> = row.split_whitespace().collect();
        let at = words.iter().position(|s| *s == ".data.rel.ro").unwrap();
        let address = u64::from_str_radix(words[at + 2], 16).unwrap();
        assert!((start..start + size).contains(&address), "{text}: {headers}");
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
    std::fs::write(&script, "SECTIONS { .ins : { LONG(a) } } INSERT AFTER .text; a = 7;").unwrap();
    for before in [true, false] {
        let mut cmd = Command::new(bald_bfd_executable());
        if before {
            cmd.args(["--defsym", "a=16"]);
        }
        cmd.arg("-T").arg(&script);
        if !before {
            cmd.args(["--defsym", "a=16"]);
        }
        output_ok(cmd.arg(&object).arg("-o").arg(&image), "GNU trailing INSERT definition");
        assert_eq!(sym_addr_opt(&image, "a"), Some(16));
    }
    std::fs::write(&script, "SECTIONS { .text 0x400000 : { *(.text) } }").unwrap();
    output_ok(
        Command::new(bald_bfd_executable())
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
            Command::new(bald_bfd_executable())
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
    bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
    let full = t.path("full.ld");
    let first = t.path("first.ld");
    let last = t.path("last.ld");
    std::fs::write(&full, "SECTIONS { .text 0x400000 : { *(.text) } }").unwrap();
    std::fs::write(&first, "SECTIONS { .bar : { bar = .; BYTE(2) } } INSERT AFTER .foo;").unwrap();
    std::fs::write(&last, "SECTIONS { .foo : { foo = .; BYTE(1) } } INSERT AFTER .text;").unwrap();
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
    let object = t.obj("bounds.s", ".text\n.globl _start\n_start: ret\n.data\n.byte 1\n.bss\n.zero 8\n", &[]);
    let script = t.path("script.ld");
    let image = t.path("image");
    for (anchor, bound) in [(".data", "_edata"), (".bss", "_end")] {
        std::fs::write(
            &script,
            format!("SECTIONS {{ .ins : {{ BYTE(1) }} . = ALIGN(0x1000); after = .; }} INSERT AFTER {anchor};"),
        )
        .unwrap();
        output_ok(
            Command::new(bald_bfd_executable()).arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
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
    std::fs::write(&script, "SECTIONS { .ins : { BYTE(3) } } INSERT AFTER .data;").unwrap();
    let image = t.path("image");
    for lld in [false, true] {
        let linker = t.path(if lld { "ld.lld" } else { "ld.bfd" });
        bald_test_support_lld::stage_elf_linker(bald_bfd_executable(), &linker).unwrap();
        output_ok(
            Command::new(linker).arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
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
    std::fs::write(&script, "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .data;").unwrap();
    for policy in ["--unique", "--orphan-handling=discard"] {
        let mut reports = Vec::new();
        for linker in [std::path::PathBuf::from("ld"), bald_bfd_executable()] {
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
            let result = Command::new("readelf").arg("-SW").arg(image).output().unwrap();
            let text = String::from_utf8(result.stdout).unwrap();
            reports.push(
                [".text", ".data", ".bss", ".text.hot", ".rodata.k", ".foo"]
                    .map(|name| text.lines().filter(|line| line.split_whitespace().any(|word| word == name)).count()),
            );
        }
        assert_eq!(reports[0], reports[1], "{policy}");
    }
}

#[test]
fn gnu_insert_trailing_cli_dot_is_before_default_sections() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("dot.s", ".globl _start\n.text\n_start: ret\n.data\n.quad 1\n", &[]);
    let script = t.path("insert.ld");
    std::fs::write(&script, "SECTIONS { .ins : { BYTE(1) } } INSERT AFTER .text;").unwrap();
    for (expr, expected) in [("v=.", 0), ("v=ALIGN(32)", 0), ("v=.+0x10", 16)] {
        let image = t.path("image");
        output_ok(
            Command::new(bald_bfd_executable())
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("--defsym")
                .arg(expr)
                .arg("-o")
                .arg(&image),
            "trailing CLI dot",
        );
        assert_eq!(sym_addr_opt(&image, "v"), Some(expected), "{expr}");
    }
}

#[test]
fn gnu_assignments_between_inserts_move_with_following_group() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("multi.s", ".globl _start,b\n.text\n_start: ret\nb: ret\n.data\n.quad a\n", &[]);
    let script = t.path("i.ld");
    std::fs::write(&script,"SECTIONS { .ins : { LONG(a) } } INSERT AFTER .text; a = 7; SECTIONS { .in2 : { LONG(2) } } INSERT AFTER .data;").unwrap();
    for rhs in ["a=0x10", "a=b"] {
        let image = t.path("image");
        output_ok(
            Command::new(bald_bfd_executable())
                .arg("-T")
                .arg(&script)
                .arg("--defsym")
                .arg(rhs)
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "multiple INSERT assignment",
        );
        assert_eq!(sym_addr_opt(&image, "a"), Some(7));
    }
}

#[test]
fn gnu_writable_insert_before_rodata_keeps_relro() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object=t.obj("before-rodata.s", ".globl _start,inserted,ro\n.text\n_start: ret\n.section .rodata,\"a\"\nro: .quad 5\n.section .data.rel.ro,\"aw\"\n.quad _start\n.section .custom,\"aw\"\ninserted: .quad 7\n.data\n.quad 9\n", &[]);
    let script = t.path("i.ld");
    std::fs::write(&script, "SECTIONS { .ins : { *(.custom) } } INSERT BEFORE .rodata;").unwrap();
    for mode in ["-pie", "-shared", "-no-pie"] {
        let image = t.path("image");
        output_ok(
            Command::new(bald_bfd_executable()).arg(mode).arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
            "before rodata link",
        );
        assert!(sym_addr_opt(&image, "inserted").unwrap() < sym_addr_opt(&image, "ro").unwrap());
        let output = Command::new("readelf").arg("-lW").arg(&image).output().unwrap();
        let text = String::from_utf8(output.stdout).unwrap();
        assert!(text.contains("GNU_RELRO"), "{text}");
        assert!(text.lines().any(|l| l.contains("LOAD") && l.contains("RWE")), "{text}");
    }
}

#[test]
fn gnu_insert_trailing_dot_replays_default_bound_alignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object=t.obj("align.s", ".globl _start\n.text\n_start: ret\n .data\n.globl data_v\ndata_v: .byte 7\n.bss\n.zero 3\n.section .foo,\"aw\"\n.globl ins_v\nins_v: .byte 1\n", &[]);
    for (anchor, expression, bound) in [(".data1", ". = ALIGN(0x1000);", "_edata"), (".bss", ". += 0x101;", "_end")] {
        let script = t.path("i.ld");
        std::fs::write(&script, format!("SECTIONS {{ .ins : {{ *(.foo) }} {expression} }} INSERT AFTER {anchor};"))
            .unwrap();
        let mut values = Vec::new();
        for linker in [std::path::PathBuf::from("ld"), bald_bfd_executable()] {
            let image = t.path("image");
            output_ok(
                Command::new(linker).arg("-T").arg(&script).arg(&object).arg("-o").arg(&image),
                "trailing dot bound",
            );
            let value = sym_addr_opt(&image, bound).unwrap();
            if bound == "_edata" {
                values.push(value - sym_addr_opt(&image, "data_v").unwrap());
            } else {
                assert_eq!(value, (sym_addr_opt(&image, "ins_v").unwrap() + 1 + 0x101).next_multiple_of(8));
                values.push(value % 8);
            }
        }
        assert_eq!(values[0], values[1], "{anchor} {bound}");
    }
}

#[test]
fn gnu_insert_can_anchor_to_a_later_fragment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "later.s",
        ".globl _start,foo,bar,datum\n.text\n_start: ret\n.data\ndatum: .quad 11\n\
         .section .foo,\"aw\"\nfoo: .quad 7\n.section .bar,\"a\"\nbar: .byte 3\n",
        &[],
    );
    let base = t.path("base.ld");
    let first = t.path("first.ld");
    let later = t.path("later.ld");
    std::fs::write(&base, "SECTIONS { . = 0x100000; .text : { *(.text) } .data : { *(.data) } }").unwrap();
    std::fs::write(&first, "SECTIONS { .bar : { *(.bar) } } INSERT AFTER .foo;").unwrap();
    std::fs::write(&later, "SECTIONS { .foo : { *(.foo) } } INSERT AFTER .text;").unwrap();
    for linker in std::iter::once(bald_bfd_executable()).chain(system_ld().map(std::path::PathBuf::from)) {
        for positional in [false, true] {
            for (scripts, failure, bar) in [
                (vec![&base, &first, &later], None, 0x100011),
                (vec![&first, &later, &base], None, 0),
                (vec![&base, &later], Some(".text not found for insert"), 0),
                (vec![&base, &first], Some(".foo not found for insert"), 0),
                (vec![&base, &later, &first], Some(".text not found for insert"), 0),
            ] {
                if positional && scripts[0] != &base {
                    continue; // A positional full script retains the built-in layout.
                }
                let image = t.path("image");
                let mut c = Command::new(&linker);
                for (index, script) in scripts.iter().enumerate() {
                    if index == 0 || !positional {
                        c.arg("-T");
                    }
                    c.arg(script);
                }
                let output = c.arg(&object).arg("-o").arg(&image).output().unwrap();
                if let Some(failure) = failure {
                    assert!(!output.status.success(), "{linker:?} {scripts:?}");
                    assert!(String::from_utf8_lossy(&output.stderr).contains(failure), "{output:?}");
                } else {
                    assert!(output.status.success(), "{linker:?} {scripts:?}: {output:?}");
                    for (name, address) in [("_start", 0x100000), ("foo", 0x100001), ("datum", 0x100009), ("bar", bar)]
                    {
                        assert_eq!(sym_addr_opt(&image, name), Some(address), "{linker:?} {scripts:?} {positional}");
                    }
                }
            }
        }
    }
}

#[test]
fn gnu_small_data_and_bss_bounds_follow_insert_statement_phases() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    for (triple, emulation, end_name) in
        [("riscv64-linux-gnu", "elf64lriscv", "__BSS_END__"), ("aarch64-linux-gnu", "aarch64linux", "__end__")]
    {
        for small in [false, true] {
            let source = t.path("cross.s");
            let object = t.path("cross.o");
            let small_sections = if small {
                ".section .sdata,\"aw\"\n.quad 5\n.globl sdata_end\nsdata_end:\n.section .sbss,\"aw\",@nobits\n.zero 8\n"
            } else {
                ""
            };
            std::fs::write(&source,format!(".globl _start\n.text\n_start: ret\n.data\n.quad __bss_start,{end_name}\n{}\n.bss\n.zero 8\n.section .custom,\"aw\"\n.globl ins_start,ins_end\nins_start: .quad 7\nins_end:\n",small_sections)).unwrap();
            output_ok(
                Command::new("clang").args(["-target", triple, "-c"]).arg(&source).arg("-o").arg(&object),
                "assemble bound matrix",
            );
            let anchors = if triple.starts_with("riscv") {
                vec![("BEFORE", ".sbss"), ("AFTER", ".sbss"), ("AFTER", ".sdata"), ("AFTER", ".bss")]
            } else {
                vec![("AFTER", ".bss")]
            };
            for (direction, anchor) in anchors {
                let script = t.path("i.ld");
                let image = t.path("image");
                std::fs::write(&script, format!("SECTIONS {{ .ins : {{ *(.custom) }} }} INSERT {direction} {anchor};"))
                    .unwrap();
                output_ok(
                    Command::new(bald_bfd_executable())
                        .args(["-m", emulation])
                        .arg("-T")
                        .arg(&script)
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "cross bound INSERT",
                );
                let start = sym_addr_opt(&image, "ins_start").unwrap();
                let end = sym_addr_opt(&image, "ins_end").unwrap();
                if anchor == ".bss" {
                    assert_eq!(sym_addr_opt(&image, end_name), Some(end.next_multiple_of(8)));
                }
                if anchor == ".sbss" && direction == "BEFORE" {
                    assert_eq!(sym_addr_opt(&image, "__bss_start"), Some(end));
                }
                if anchor == ".sbss" && direction == "AFTER" && !small {
                    assert_eq!(sym_addr_opt(&image, "__bss_start"), Some(start));
                }
                if anchor == ".sdata" && small {
                    assert_eq!(sym_addr_opt(&image, "_edata"), sym_addr_opt(&image, "sdata_end"));
                }
            }
        }
    }
}

#[test]
fn gnu_gc_empty_data_cursors_include_late_inserted_writable_sections() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object=t.obj("gc-cursor.s", ".globl _start\n.text\n_start: lea _edata(%rip),%rdi\nlea _end(%rip),%rcx\n1: cmp %rcx,%rdi\njae 2f\nmovb $0,(%rdi)\ninc %rdi\njmp 1b\n2: mov $60,%eax\nxor %edi,%edi\nsyscall\n.section .data.unused,\"aw\"\n.quad 1\n.section .bss.unused,\"aw\",@nobits\n.zero 32\n.section .foo,\"aw\"\n.quad 7\n", &[]);
    for direction in ["BEFORE", "AFTER"] {
        let script = t.path("i.ld");
        let image = t.path("image");
        std::fs::write(&script, format!("SECTIONS {{ .foo : {{ KEEP(*(.foo)) }} }} INSERT {direction} .bss;")).unwrap();
        output_ok(
            Command::new(bald_bfd_executable())
                .arg("--gc-sections")
                .arg("-T")
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "GC cursor link",
        );
        assert!(Command::new(&image).status().unwrap().success());
    }
}

#[test]
fn gnu_missing_sdata_assignment_keeps_its_statement_cursor() {
    if !elf_x86_64_host() {
        return;
    }
    let t = TestDir::new();
    let source = t.path("s.s");
    let object = t.path("s.o");
    std::fs::write(&source,".globl _start\n.text\n_start: ret\n.data\n.quad __SDATA_BEGIN__\n.section .custom,\"aw\"\n.globl ins_end\n.quad 7\nins_end:\n.bss\n.zero 8\n").unwrap();
    output_ok(
        Command::new("clang").args(["-target", "riscv64-linux-gnu", "-c"]).arg(&source).arg("-o").arg(&object),
        "assemble missing sdata",
    );
    let script = t.path("i.ld");
    let image = t.path("image");
    std::fs::write(&script, "SECTIONS { .ins : { *(.custom) } } INSERT AFTER .data;").unwrap();
    output_ok(
        Command::new(bald_bfd_executable())
            .args(["-m", "elf64lriscv"])
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "missing sdata cursor",
    );
    assert_eq!(sym_addr_opt(&image, "__SDATA_BEGIN__"), sym_addr_opt(&image, "ins_end"));
    let table = Command::new("nm").arg(&image).output().unwrap();
    let table = String::from_utf8(table.stdout).unwrap();
    assert!(table.lines().any(|line| line.ends_with(" D __SDATA_BEGIN__")));
    assert!(table.lines().any(|line| line.ends_with(" B __bss_start")));
}
