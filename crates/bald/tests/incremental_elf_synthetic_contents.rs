//! Synthetic bytes and slot tails must survive ordinary body patches.
use bald_test_support_incremental::{cache, checked, compile_asm, fixture};
use std::{path::Path, process::Command};

fn link(dir: &Path, args: &[&str], fresh: bool, range: Option<u64>) -> String {
    let mut command = Command::new(env!("CARGO_BIN_EXE_bald"));
    command
        .current_dir(dir)
        .args(["--no-fork", "--threads=1", "--stats"])
        .args(args)
        .args(["-o", if fresh { "scratch/out" } else { "out" }])
        .env("BALD_CACHE", cache(dir, fresh));
    if let Some(range) = range {
        command.env("BALD_INTERNAL_TEST_AARCH64_BRANCH_RANGE", range.to_string());
    }
    checked(&mut command)
}
fn equal(dir: &Path, args: &[&str], range: Option<u64>) {
    link(dir, args, true, range);
    assert_eq!(
        std::fs::read(dir.join("out")).unwrap(),
        std::fs::read(dir.join("scratch/out")).unwrap()
    );
}
#[test]
fn aarch64_body_patches_preserve_trailing_veneers() {
    let temp = fixture();
    let dir = temp.path();
    let args = ["--incremental", "-e", "_start", "input.o"];
    for value in 1..=3 {
        compile_asm(
            dir,
            "aarch64-linux-gnu",
            "input",
            &format!(
                ".section .text.first,\"ax\"\n.globl first\nfirst:\n.rept 51\nnop\n.endr\nret\n\
             .section .text.mid,\"ax\"\n.rept 51\nnop\n.endr\nret\n\
             .section .text.start,\"ax\"\n.globl _start\n_start:\nbl first\n.rept 13\nnop\n.endr\nmov w0,#{value}\nret\n"
            ),
        );
        let log = link(dir, &args, false, Some(416));
        if value > 1 {
            assert!(log.contains("bald: patch-link"), "{log}");
        }
        equal(dir, &args, Some(416));
    }
}
#[test]
fn resized_bodies_track_their_current_size_and_clear_shrunken_tails() {
    for arm in [false, true] {
        let temp = fixture();
        let dir = temp.path();
        let triple = if arm {
            "aarch64-linux-gnu"
        } else {
            "x86_64-linux-gnu"
        };
        let pointer = if arm { "" } else { ".quad target\n" };
        let args = ["--incremental", "-e", "_start", "input.o"];
        for (step, (count, value)) in [(8, 1), (9, 1), (9, 2), (9, 2), (7, 2), (8, 2), (8, 2)]
            .into_iter()
            .enumerate()
        {
            let instruction = if arm {
                format!("mov w0,#{value}")
            } else {
                format!("mov ${value},%eax")
            };
            compile_asm(
                dir,
                triple,
                "input",
                &format!(
                    ".text\n.globl _start\n.type _start,@function\n_start:\n{instruction}\n.rept {count}\nnop\n.endr\nret\n{pointer}.size _start,.-_start\n.data\ntarget: .quad 1\n"
                ),
            );
            let log = link(dir, &args, false, None);
            if step > 0 {
                let phase = if step == 3 || step == 6 {
                    "bald: null-link"
                } else {
                    "bald: patch-link"
                };
                assert!(log.contains(phase), "{arm} {step}: {log}");
            }
            equal(dir, &args, None);
        }
    }
}
#[test]
fn noload_attribute_hosts_keep_zero_contents_through_body_patches() {
    for triple in ["riscv64-linux-gnu", "riscv32-linux-gnu"] {
        for partial in [false, true] {
            for host in [".attrs", ".riscv.attributes"] {
                for kind in ["", "(INFO)", "(COPY)", "(NOLOAD)"] {
                    for payload in [".debug_payload", ".ro_payload"] {
                        for first in [false, true] {
                            let temp = fixture();
                            let dir = temp.path();
                            let body = if first {
                                format!("*({payload}) *(.riscv.attributes)")
                            } else {
                                format!("*(.riscv.attributes) *({payload})")
                            };
                            std::fs::write(dir.join("layout.ld"), format!(
                                "SECTIONS {{ .text 0x8000 : {{ *(.text) }} {host} 0x9001 {kind} : {{ {body} }} .tail : {{ BYTE(0x5a); }} /DISCARD/ : {{ *(.ro_payload .debug_payload) }} }}")).unwrap();
                            let mut args = vec!["-T", "layout.ld", "-e", "_start", "input.o"];
                            if partial {
                                args.push("-r");
                            }
                            for value in 1..=3 {
                                compile_asm(
                                    dir,
                                    triple,
                                    "input",
                                    &format!(
                                        ".attribute stack_align,16\n.option norvc\n.text\n.globl _start\n_start:\nli a0,{value}\nnop\nret\n.section .debug_payload,\"\"\n.byte 1,2,3\n.section .ro_payload,\"a\"\n.byte 1,2,3\n"
                                    ),
                                );
                                let log = link(dir, &args, false, None);
                                if value > 1 {
                                    assert!(
                                        log.contains("bald: patch-link"),
                                        "{triple} {partial} {host} {kind} {payload} {first}: {log}"
                                    );
                                }
                                equal(dir, &args, None);
                            }
                        }
                    }
                }
            }
        }
    }
}

#[test]
fn section_resizes_do_not_invalidate_unchanged_symbol_sizes() {
    let temp = fixture();
    let dir = temp.path();
    let args = ["--incremental", "-e", "_start", "input.o"];
    for (step, count) in [16, 17, 16].into_iter().enumerate() {
        compile_asm(
            dir,
            "x86_64-linux-gnu",
            "input",
            &format!(
                ".text\n.globl _start\n_start: mov $1,%eax\n.rept {count}\nnop\n.endr\nret\n\
             .data\n.quad fixed@SIZE\n.globl fixed\nfixed: .long 7\n.size fixed,4\n"
            ),
        );
        let log = link(dir, &args, false, None);
        if step > 0 {
            assert!(log.contains("bald: patch-link"), "{log}");
        }
        equal(dir, &args, None);
    }
}

#[test]
fn noload_attribute_headers_converge_with_sizeof_headers_and_spares() {
    for triple in [
        "riscv64-linux-gnu",
        "riscv32-linux-gnu",
        "x86_64-linux-gnu",
        "i686-linux-gnu",
    ] {
        for interpreter in [false, true] {
            let temp = fixture();
            let dir = temp.path();
            std::fs::write(
                dir.join("layout.ld"),
                "SECTIONS { .text (0x8000 + SIZEOF_HEADERS) : { *(.text) } \
                 .interp : { *(.interp) } \
                 .attrs 0x9001 (NOLOAD) : { *(.riscv.attributes) *(.ro_payload) } \
                 .tail : { BYTE(0x5a); } }",
            )
            .unwrap();
            let args = [
                "--incremental",
                "--spare-program-headers=3",
                "-T",
                "layout.ld",
                "-e",
                "_start",
                "input.o",
            ];
            for value in 1..=3 {
                let body = if triple.starts_with("riscv") {
                    format!(
                        ".attribute stack_align,16\n.option norvc\n.text\n.globl _start\n_start: li a0,{value}\nnop\nret\n"
                    )
                } else {
                    format!(".text\n.globl _start\n_start: mov ${value},%eax\nret\n")
                };
                let loader = if interpreter {
                    ".section .interp,\"a\",@progbits\n.asciz \"/test/loader\"\n"
                } else {
                    ""
                };
                compile_asm(
                    dir,
                    triple,
                    "input",
                    &format!("{body}.section .ro_payload,\"a\"\n.byte 1,2,3\n{loader}"),
                );
                let log = link(dir, &args, false, None);
                if value > 1 {
                    assert!(log.contains("bald: patch-link"), "{triple}: {log}");
                }
                let headers = Command::new("llvm-readelf")
                    .arg("-lW")
                    .arg(dir.join("out"))
                    .output()
                    .unwrap();
                assert!(
                    headers.status.success(),
                    "{triple}: {}",
                    String::from_utf8_lossy(&headers.stderr)
                );
                let headers = String::from_utf8(headers.stdout).unwrap();
                for (kind, count) in [("NULL", 3), ("INTERP", usize::from(interpreter))] {
                    assert_eq!(
                        headers
                            .lines()
                            .filter(|line| line.split_whitespace().next() == Some(kind))
                            .count(),
                        count,
                        "{triple}: {headers}"
                    );
                }
                if interpreter {
                    assert!(headers.contains("/test/loader"), "{triple}: {headers}");
                }
                equal(dir, &args, None);
            }
        }
    }
}
