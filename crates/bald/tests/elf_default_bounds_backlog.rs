#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::{readelf_stdout, sym_addr};
use std::process::Command;

#[test]
fn explicit_vmas_and_default_statement_bounds() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("bounds.s", ".text\n.balign 32\n.globl _start\n_start: ret\n.data\n.balign 32\n.quad 1\n.bss\n.balign 32\n.zero 32\n", &[]);
    for (flag, symbol, expected) in [
        ("-Tdata=0x600003", "_edata", 0x60000b),
        ("-Tbss=0x700003", "_end", 0x700028),
    ] {
        let image = t.path("image");
        output_ok(
            Command::new(bald_executable())
                .args(["--no-fork", flag])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "explicit VMA",
        );
        assert_eq!(sym_addr(&image, symbol), expected);
    }
}

#[test]
fn exported_end_keeps_section_identity_after_alignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "end.s",
        ".text\n.globl _start\n_start: ret\n.data\n.long 3\n",
        &[],
    );
    let image = t.path("image");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "-pie", "-E"])
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "export end",
    );
    let table = readelf_stdout(&["--dyn-syms", "-W"], &image);
    let end = table
        .lines()
        .find(|line| line.split_whitespace().last() == Some("_end"))
        .unwrap();
    assert!(!end.contains("ABS"), "{end}");
}

#[test]
fn copy_storage_follows_moved_bss() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let library = t.obj(
        "library.s",
        ".data\n.globl value\n.type value,@object\n.size value,8\nvalue: .quad 42\n",
        &[],
    );
    let shared = t.path("libvalue.so");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "-shared"])
            .arg(&library)
            .arg("-o")
            .arg(&shared),
        "library",
    );
    let object = t.obj(
        "copy.s",
        ".globl _start\n_start: mov value(%rip),%rdi\nsub $42,%rdi\nmov $60,%eax\nsyscall\n",
        &[],
    );
    let image = t.path("copy");
    output_ok(
        Command::new(bald_executable())
            .args([
                "--no-fork",
                "-Tbss=0x700000",
                "--dynamic-linker=/lib64/ld-linux-x86-64.so.2",
            ])
            .arg(&object)
            .arg(&shared)
            .arg("-o")
            .arg(&image),
        "COPY storage",
    );
    assert_eq!(sym_addr(&image, "value"), 0x700000);
    assert_eq!(Command::new(&image).status().unwrap().code(), Some(0));
}

#[test]
fn gnu_large_code_contributes_to_etext() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("large.s", ".text\n.globl _start\n_start: ret\n.section .ltext,\"axl\",@progbits\n.space 32\n.globl code_end\ncode_end:\n.data\n.quad _etext\n", &[]);
    let image = t.path("large");
    output_ok(
        Command::new(bald_executable())
            .arg("--no-fork")
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "large text",
    );
    assert_eq!(sym_addr(&image, "_etext"), sym_addr(&image, "code_end"));
}

#[test]
fn positional_outputs_follow_default_end_assignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("tail.s", ".text\n.globl _start\n_start: ret\n.bss\n.zero 16\n.globl bss_end\nbss_end:\n.section .tag,\"aw\"\n.quad 1\n", &[]);
    for alignment in ["", "ALIGN(0x1000)"] {
        let script = t.path("tail.ld");
        std::fs::write(
            &script,
            format!("SECTIONS {{ .mine {alignment} : {{ *(.tag) }} }}"),
        )
        .unwrap();
        let image = t.path("tail");
        output_ok(
            Command::new(bald_executable())
                .arg("--no-fork")
                .arg(&object)
                .arg(&script)
                .arg("-o")
                .arg(&image),
            "positional tail",
        );
        assert_eq!(sym_addr(&image, "_end"), sym_addr(&image, "bss_end"));
    }
}

#[test]
fn lld_header_markers_and_custom_overwrites() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let alias = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &alias).unwrap();
    let object = t.obj("headers.s", ".text\n.globl _start\n_start: ret\n.data\n.quad __executable_start, __dso_handle, __ehdr_start\n.section .foo,\"a\"\n.quad 1\n", &[]);
    let script = t.path("headers.ld");
    std::fs::write(
        &script,
        "SECTIONS { . = 0x10000; .text : { *(.text) } .data : { *(.data) } }",
    )
    .unwrap();
    let image = t.path("headers");
    output_ok(
        Command::new(&alias)
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "LLD header markers",
    );
    for name in ["__executable_start", "__dso_handle", "__ehdr_start"] {
        assert_eq!(sym_addr(&image, name), 0);
    }
    std::fs::write(&script, "OVERWRITE_SECTIONS { .foo : { *(.foo) } }").unwrap();
    output_ok(
        Command::new(&alias)
            .arg("-T")
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "custom overwrite",
    );
}

#[test]
fn empty_data_and_relro_bounds_keep_the_writable_cursor() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("empty.s", ".text\n.globl _start\n_start: ret\n", &[]);
    let image = t.path("empty");
    for flags in [vec!["--gc-sections", "-n"], vec!["-pie", "-E"]] {
        output_ok(
            Command::new(bald_executable())
                .arg("--no-fork")
                .args(&flags)
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "empty data cursor",
        );
        let edata = sym_addr(&image, "_edata");
        assert_eq!(edata % 4096, 0);
        assert_eq!(edata, sym_addr(&image, "__bss_start"));
        if flags.contains(&"-pie") {
            let headers = readelf_stdout(&["-lW"], &image);
            let relro = headers
                .lines()
                .find(|line| line.trim_start().starts_with("GNU_RELRO"))
                .unwrap();
            let fields: Vec<_> = relro.split_whitespace().collect();
            let parse = |s: &str| u64::from_str_radix(s.trim_start_matches("0x"), 16).unwrap();
            assert!(edata >= parse(fields[2]) + parse(fields[5]));
        }
    }
}

#[test]
fn empty_interp_anchors_writable_orphans_after_alignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("anchor.s", ".text\n.globl _start\n_start: ret\n.section .rodata,\"a\"\n.quad 1\n.data\n.globl datum\ndatum: .quad 1\n.bss\n.zero 8\n", &[]);
    let script = t.path("anchor.ld");
    std::fs::write(&script, "SECTIONS { .text : { *(.text) } .rodata : { *(.rodata) } . = ALIGN(0x1000); .interp : { *(.interp) } }").unwrap();
    let image = t.path("anchor");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "-static", "-T"])
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "empty interpreter anchor",
    );
    assert!(sym_addr(&image, "datum") >= 0x1000);
}

#[test]
fn target_bounds_override_inputs_and_obey_shared_script_policy() {
    for (triple, name) in [("aarch64", "__bss_start__"), ("riscv64", "__DATA_BEGIN__")] {
        let t = TestDir::new();
        let source = t.path("target.s");
        let object = t.path("target.o");
        std::fs::write(&source, format!(".text\n.globl _start\n_start: ret\n.data\n.quad {name}\n.globl {name}\n.set {name},0x1234\n.bss\n.zero 8\n")).unwrap();
        let Ok(output) = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
        else {
            return;
        };
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        let image = t.path("target");
        output_ok(
            Command::new(bald_executable())
                .args(["--no-fork", "-pie", "-E"])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "target assignment",
        );
        assert_ne!(sym_addr(&image, name), 0x1234);
        let table = readelf_stdout(&["--dyn-syms", "-W"], &image);
        assert!(
            table
                .lines()
                .any(|line| line.split_whitespace().last() == Some(name)),
            "{table}"
        );
    }
}

#[test]
fn riscv_bss_statement_precedes_explicit_sbss_and_insert_before_bss() {
    let t = TestDir::new();
    let source = t.path("riscv.s");
    let object = t.path("riscv.o");
    std::fs::write(&source, ".text\n.globl _start\n_start: ret\n.section .sdata,\"aw\"\n.word 1\n.section .sbss,\"aw\",@nobits\n.zero 8\n.bss\n.zero 8\n").unwrap();
    let Ok(output) = Command::new("llvm-mc")
        .args(["-filetype=obj", "-triple", "riscv64"])
        .arg(&source)
        .arg("-o")
        .arg(&object)
        .output()
    else {
        return;
    };
    assert!(output.status.success());
    let image = t.path("riscv");
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "--section-start=.sbss=0x700000"])
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "explicit sbss",
    );
    assert_eq!(sym_addr(&image, "__bss_start"), sym_addr(&image, "_edata"));
    std::fs::write(&source, ".text\n.globl _start\n_start: ret\n.data\n.word 1\n.bss\n.zero 8\n.section .extra,\"aw\"\n.quad 7\n").unwrap();
    output_ok(
        Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", "riscv64"])
            .arg(&source)
            .arg("-o")
            .arg(&object),
        "assemble insert",
    );
    let script = t.path("insert.ld");
    std::fs::write(
        &script,
        "SECTIONS { .extra : { *(.extra) } } INSERT BEFORE .bss;",
    )
    .unwrap();
    output_ok(
        Command::new(bald_executable())
            .args(["--no-fork", "-T"])
            .arg(&script)
            .arg(&object)
            .arg("-o")
            .arg(&image),
        "insert before bss",
    );
    assert_eq!(sym_addr(&image, "__bss_start"), sym_addr(&image, "_edata"));
}

#[test]
fn shared_target_bounds_are_exported_or_imported_as_the_script_requires() {
    for (triple, provided, imported) in [
        ("aarch64", "__bss_start__", "__tdata_start"),
        ("riscv64", "_end", "__DATA_BEGIN__"),
    ] {
        let t = TestDir::new();
        let source = t.path("shared.s");
        let object = t.path("shared.o");
        let image = t.path("shared.so");
        std::fs::write(
            &source,
            format!(".data\n.quad {provided}, {imported}\n.bss\n.zero 8\n"),
        )
        .unwrap();
        let Ok(output) = Command::new("llvm-mc")
            .args(["-filetype=obj", "-triple", triple])
            .arg(&source)
            .arg("-o")
            .arg(&object)
            .output()
        else {
            return;
        };
        assert!(output.status.success());
        output_ok(
            Command::new(bald_executable())
                .args(["--no-fork", "-shared"])
                .arg(&object)
                .arg("-o")
                .arg(&image),
            "shared target bounds",
        );
        let table = readelf_stdout(&["--dyn-syms", "-W"], &image);
        for (name, undefined) in [(provided, false), (imported, true)] {
            let line = table
                .lines()
                .find(|line| line.split_whitespace().last() == Some(name))
                .unwrap_or_else(|| panic!("{name}: {table}"));
            assert_eq!(line.contains("UND"), undefined, "{line}");
        }
    }
}

#[test]
fn rodata_segment_is_ignored_without_separate_code() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj(
        "noseparate.s",
        ".text\n.globl _start\n_start: ret\n.data\n.quad 1\n.bss\n.zero 8\n",
        &[],
    );
    let ordinary = t.path("ordinary");
    let requested = t.path("requested");
    for (image, extra) in [
        (&ordinary, vec![]),
        (&requested, vec!["-Trodata-segment=0x800000"]),
    ] {
        output_ok(
            Command::new(bald_executable())
                .args(["--no-fork", "-z", "noseparate-code"])
                .args(extra)
                .arg(&object)
                .arg("-o")
                .arg(image),
            "noseparate rodata segment",
        );
    }
    for name in ["_start", "_edata", "__bss_start", "_end"] {
        assert_eq!(sym_addr(&ordinary, name), sym_addr(&requested, name));
    }
}
