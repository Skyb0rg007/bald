//! Relocation normalization must retain every opcode and register bit that
//! can change the relocated instruction's behavior.
use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{available, clang_object, read_at_va, readelf, sym_addr};
use std::path::Path;
use std::process::Command;

fn check(target: &str, setup: &str, first: &str, second: &str, size: usize) {
    if !available("clang") || !available(readelf()) || !available("llvm-nm") {
        eprintln!("skipping: clang or ELF inspection tools unavailable");
        return;
    }
    let t = TestDir::new();
    let src = t.path("input.s");
    let flags = ["-target", target, "-mcpu=generic"];
    // Probe separately: LLVM builds can omit a target's assembler.
    std::fs::write(&src, ".text\n").unwrap();
    if !Command::new("clang")
        .args(flags)
        .arg("-c")
        .arg(&src)
        .arg("-o")
        .arg(t.path("probe.o"))
        .output()
        .is_ok_and(|out| out.status.success())
    {
        eprintln!("skipping: clang {target} assembler unavailable");
        return;
    }
    let source = |revision| {
        let mut source = setup.to_owned();
        let start = if target.starts_with("aarch64") {
            "bl f\nmov x19,x0\nbl g\ncmp x0,x19\ncset w0,ne\nmov x8,#93\nsvc #0\n"
        } else if target.starts_with("powerpc") {
            "li 4,1\nli 5,2\nbl f\nmr 31,3\nbl g\nsubf 3,31,3\nli 0,1\nsc\n"
        } else {
            "mov 10,%o0\nmov 1,%o1\nmov 2,%o2\ncall f\nnop\nmov %o0,%l0\n\
             mov 10,%o0\ncall g\nnop\nsub %o0,%l0,%o0\nmov 1,%g1\nta 0x6d\n"
        };
        source += &format!(".text\n.globl _start\n_start:\n{start}");
        for (name, body) in [("f", first), ("g", second), ("h", first)] {
            source += &format!(
                ".section .text.{name},\"ax\",@progbits\n\
                 .globl {name}\n.type {name},@function\n{name}:\n\
                 {body}\n.size {name},.-{name}\n"
            );
        }
        // Inspect references instead of relying on folded symtab aliases.
        source += &format!(".data\n.globl probes\nprobes: .quad f,g,h\n.quad {revision}\n");
        source
    };
    let object = clang_object(&src, &source(1), &flags);
    let link = |image: &Path, icf: &str, incremental: bool| {
        let mut command = Command::new(bald_executable());
        command
            .args(["--no-fork", "--threads=1", "--stats", icf])
            .arg(&object)
            .arg("-o")
            .arg(image);
        if incremental {
            command
                .arg("--incremental")
                .env("BALD_CACHE", t.path("cache"));
        } else {
            command.env("BALD_CACHE", "0");
        }
        output_ok(&mut command, "link ICF instruction fixture")
    };
    let pointers = |image: &Path| {
        let bytes = read_at_va(image, sym_addr(image, "probes"), 24);
        bytes
            .as_chunks::<8>()
            .0
            .iter()
            .map(|bytes| {
                let bytes = *bytes;
                if target.starts_with("aarch64") || target.starts_with("powerpc64le") {
                    u64::from_le_bytes(bytes)
                } else {
                    u64::from_be_bytes(bytes)
                }
            })
            .collect::<Vec<_>>()
    };
    let run = |image: &Path| {
        let qemu = if target.starts_with("aarch64") {
            "qemu-aarch64-static"
        } else if target.starts_with("powerpc64le") {
            "qemu-ppc64le-static"
        } else if target.starts_with("powerpc64") {
            "qemu-ppc64-static"
        } else {
            "qemu-sparc64-static"
        };
        if available(qemu) {
            let mut command = Command::new(qemu);
            if target.starts_with("powerpc") {
                command.args(["-cpu", "power10"]);
            }
            let out = command.arg(image).output().unwrap();
            assert_eq!(out.status.code(), Some(1), "{target}: {out:?}");
        } else {
            eprintln!("skipping: runtime check needs {qemu}");
        }
    };
    let plain = t.path("plain");
    link(&plain, "--icf=none", false);
    run(&plain);
    let original = pointers(&plain);
    let first_bytes = read_at_va(&plain, original[0], size);
    let second_bytes = read_at_va(&plain, original[1], size);
    assert_ne!(
        first_bytes, second_bytes,
        "fixture must have distinct behavior"
    );
    assert_eq!(first_bytes, read_at_va(&plain, original[2], size));
    let folded = t.path("folded");
    for revision in [1, 2] {
        clang_object(&src, &source(revision), &flags);
        let out = link(&folded, "--icf=all", true);
        run(&folded);
        let addresses = pointers(&folded);
        assert_ne!(
            addresses[0], addresses[1],
            "{target}: different instructions folded"
        );
        assert_eq!(
            addresses[0], addresses[2],
            "{target}: identical instructions did not fold"
        );
        assert_eq!(read_at_va(&folded, addresses[0], size), first_bytes);
        assert_eq!(read_at_va(&folded, addresses[1], size), second_bytes);
        if revision == 2 {
            let stats = String::from_utf8_lossy(&out.stderr);
            let reused = stats
                .lines()
                .find_map(|line| line.strip_prefix("bald: incremental icf-candidates: reused "))
                .and_then(|line| line.split_whitespace().next())
                .and_then(|count| count.parse::<usize>().ok());
            assert!(reused.is_some_and(|count| count > 0), "{stats}");
        }
    }
}

#[test]
fn sparc_gotdata_preserves_register_operands() {
    check(
        "sparc64-linux-gnu",
        ".data\n.globl value\nvalue: .quad 42\n",
        ".reloc .,R_SPARC_GOTDATA_OP,value\nldx [%o0+%o1],%o0\nretl\nnop",
        ".reloc .,R_SPARC_GOTDATA_OP,value\nldx [%o0+%o2],%o0\nretl\nnop",
        12,
    );
}

#[test]
fn ppc64_prefixed_tls_preserves_base_registers_in_both_byte_orders() {
    for target in ["powerpc64-linux-gnu", "powerpc64le-linux-gnu"] {
        check(
            target,
            ".abiversion 2\n.section .tdata,\"awT\",@progbits\n\
             .globl value\n.type value,@tls_object\nvalue: .quad 42\n",
            "paddi 3,4,value@dtprel,0\nblr",
            "paddi 3,5,value@dtprel,0\nblr",
            12,
        );
    }
}

#[test]
fn aarch64_unchecked_tls_movw_preserves_movz_and_movn() {
    check(
        "aarch64-linux-gnu",
        ".section .tdata,\"awT\",@progbits\n\
         .globl value\n.type value,@tls_object\nvalue: .quad 42\n",
        "movz x0, #:tprel_g0_nc:value\nret",
        "movn x0, #:tprel_g0_nc:value\nret",
        8,
    );
}
