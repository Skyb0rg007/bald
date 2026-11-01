#![cfg(target_os = "linux")]
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, elf_x86_64_host, output_ok};
use bald_test_support_base::elf_tools::sym_addr;
use std::process::Command;

#[test]
fn inserted_cursor_replays_each_following_default_assignment() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let object = t.obj("bounds.s", ".globl _start\n_start: ret\n.data\n.balign 4096\n.globl dv\ndv: .quad 7\n.section .data1,\"aw\"\n.balign 8\n.quad 9\n.bss\n.balign 8\n.zero 8\n.section .lbss,\"aw\",@nobits\n.balign 8\n.zero 8\n.section .tag,\"a\"\n.byte 1\n", &[]);
    for anchor in [".data", ".data1", ".bss", ".lbss"] {
        for side in ["BEFORE", "AFTER"] {
            for dot in ["", ". += 0x101;", ". = ALIGN(16);"] {
                let script = t.path("insert.ld");
                std::fs::write(
                    &script,
                    format!("SECTIONS {{ .ins : {{ *(.tag) }} {dot} }} INSERT {side} {anchor};"),
                )
                .unwrap();
                let image = t.path("bald");
                let reference = t.path("gnu");
                for (linker, path) in [(bald_executable(), &image), ("ld".into(), &reference)] {
                    output_ok(
                        Command::new(linker)
                            .env("BALD_CACHE", "off")
                            .arg(&object)
                            .arg("-T")
                            .arg(&script)
                            .arg("-o")
                            .arg(path),
                        "insert bounds",
                    );
                }
                // Compare relative distances: builtin segment page offsets can differ.
                for name in ["_edata", "__bss_start", "_end"] {
                    assert_eq!(
                        sym_addr(&image, name) as i64 - sym_addr(&image, "dv") as i64,
                        sym_addr(&reference, name) as i64 - sym_addr(&reference, "dv") as i64,
                        "{side} {anchor} {dot} {name}"
                    );
                }
            }
        }
    }
}

#[test]
fn plt_payload_in_same_name_insert_host_has_file_storage() {
    if !elf_x86_64_host() {
        return;
    }
    let mut t = TestDir::new();
    let library = t.obj("lib.s", ".globl callee\ncallee: ret\n", &[]);
    let shared = t.path("lib.so");
    output_ok(
        Command::new(bald_executable())
            .env("BALD_CACHE", "off")
            .arg("-shared")
            .arg(&library)
            .arg("-o")
            .arg(&shared),
        "shared",
    );
    let object = t.obj("main.s", ".globl _start\n_start: call callee@PLT\nmov $60,%eax\nxor %edi,%edi\nsyscall\n.data\n.quad 3\n.bss\n.zero 8\n", &[]);
    for anchor in [".dynamic", ".got", ".data", ".bss"] {
        for side in ["BEFORE", "AFTER"] {
            for (mode, body) in ["-no-pie", "-pie", "-shared"].into_iter().flat_map(|mode| {
                ["*(.rela.plt)", "*(.data .data.*) *(.rela.plt)"].map(|body| (mode, body))
            }) {
                let script = t.path("plt.ld");
                std::fs::write(
                    &script,
                    format!("SECTIONS {{ .rela.plt : {{ {body} }} }} INSERT {side} {anchor};"),
                )
                .unwrap();
                let image = t.path("plt");
                output_ok(
                    Command::new(bald_executable())
                        .env("BALD_CACHE", "off")
                        .arg(mode)
                        .arg("--dynamic-linker=/lib64/ld-linux-x86-64.so.2")
                        .arg(&object)
                        .arg(&shared)
                        .arg("-T")
                        .arg(&script)
                        .arg("-o")
                        .arg(&image),
                    "PLT INSERT",
                );
                if mode != "-shared" {
                    assert!(
                        Command::new(&image).status().unwrap().success(),
                        "{side} {anchor} {mode}"
                    );
                }
                let bytes = std::fs::read(image).unwrap();
                let u64_at = |at| u64::from_le_bytes(bytes[at..at + 8].try_into().unwrap());
                let u16_at = |at| u16::from_le_bytes(bytes[at..at + 2].try_into().unwrap());
                for i in 0..u16_at(60) as usize {
                    let at = u64_at(40) as usize + i * u16_at(58) as usize;
                    if u32::from_le_bytes(bytes[at + 4..at + 8].try_into().unwrap()) == 4 {
                        assert!(u64_at(at + 24) + u64_at(at + 32) <= bytes.len() as u64);
                    }
                }
            }
        }
    }
}

#[test]
fn empty_data_pie_exports_all_default_bounds_with_section_identity() {
    use bald_test_support_base::elf_tools::readelf_stdout;
    for (target, names) in [
        (
            "aarch64-linux-gnu",
            &["__bss_start__", "__bss_end__", "_bss_end__", "__end__"][..],
        ),
        (
            "riscv64-linux-gnu",
            &["__DATA_BEGIN__", "__SDATA_BEGIN__", "__BSS_END__"][..],
        ),
    ] {
        let t = TestDir::new();
        let source = t.path("empty.s");
        for tail in [
            "",
            ".section .rodata,\"a\"\n.byte 1\n",
            ".section .tdata,\"awT\"\n.byte 1\n",
            ".section .data.rel.ro,\"aw\"\n.quad 0\n",
        ] {
            std::fs::write(
                &source,
                format!(".text\n.globl _start\n_start: .byte 0\n{tail}"),
            )
            .unwrap();
            let object = t.path("empty.o");
            output_ok(
                Command::new("clang")
                    .arg(format!("--target={target}"))
                    .arg("-c")
                    .arg(&source)
                    .arg("-o")
                    .arg(&object),
                "cross assemble",
            );
            for flag in ["noseparate-code", "separate-code"] {
                let image = t.path("empty");
                output_ok(
                    Command::new(bald_executable())
                        .env("BALD_CACHE", "off")
                        .args(["-pie", "-E", "-z", flag])
                        .arg(&object)
                        .arg("-o")
                        .arg(&image),
                    "empty PIE",
                );
                let table = readelf_stdout(&["--dyn-syms", "-W"], &image);
                for name in names {
                    let row = table
                        .lines()
                        .find(|line| line.split_whitespace().last() == Some(name))
                        .unwrap_or_else(|| panic!("missing {name}: {table}"));
                    assert!(!row.contains("ABS"), "{target} {flag}: {row}");
                }
            }
        }
    }
}
