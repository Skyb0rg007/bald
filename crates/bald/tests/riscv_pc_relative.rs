//! Direct PC-relative fields bind locally; CALL/CALL_PLT alone use the PLT.

use std::path::Path;
use std::process::{Command, Output};

use bald_test_support_base::elf_tools::{read_at_va, sym_addr};

const FORMS: [(&str, &str); 5] = [
    ("R_RISCV_JAL", ".4byte 0x000000ef"),
    ("R_RISCV_BRANCH", ".4byte 0x00000063"),
    ("R_RISCV_RVC_BRANCH", ".2byte 0xc101"),
    ("R_RISCV_RVC_JUMP", ".2byte 0xa001"),
    ("R_RISCV_32_PCREL", ".4byte 0"),
];

fn compile(dir: &Path, arch: &str, name: &str, source: &str) -> bool {
    let source_path = dir.join(format!("{name}.s"));
    std::fs::write(&source_path, source).unwrap();
    let output = Command::new("clang")
        .args(["-target", &format!("{arch}-linux-gnu"), "-c"])
        .arg(source_path)
        .arg("-o")
        .arg(dir.join(format!("{name}.o")))
        .output();
    output.is_ok_and(|output| output.status.success())
}

fn link(dir: &Path, args: &[&str], objects: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_bald"))
        .args(["--no-fork", "--threads=1", "-e", "caller", "-o"])
        .arg(dir.join("out.elf"))
        .args(args)
        .args(objects.iter().map(|name| dir.join(format!("{name}.o"))))
        .output()
        .unwrap()
}

fn setup(arch: &str) -> Option<tempfile::TempDir> {
    let dir = tempfile::tempdir().unwrap();
    if !compile(dir.path(), arch, "probe", ".text\ncaller: ret\n") {
        eprintln!("skip: clang's {arch} assembler unavailable");
        return None;
    }
    Some(dir)
}

fn source(rtype: &str, field: &str, visibility: &str) -> String {
    format!(
        ".text\n.option norvc\n.globl caller\n.type caller,@function\n\
         caller:\n.reloc ., {rtype}, callee\n{field}\nret\n\
         .globl callee\n.type callee,@function\n{visibility}\ncallee: ret\n"
    )
}

#[test]
fn shared_direct_fields_follow_gnu_binding_rules() {
    for arch in ["riscv32", "riscv64"] {
        let Some(dir) = setup(arch) else { continue };
        for (rtype, field) in FORMS {
            for visibility in ["", ".weak callee"] {
                assert!(compile(
                    dir.path(),
                    arch,
                    "input",
                    &source(rtype, field, visibility)
                ));
                for args in [&["-shared"][..], &["-shared", "--no-relax"]] {
                    let output = link(dir.path(), args, &["input"]);
                    let stderr = String::from_utf8_lossy(&output.stderr);
                    if matches!(rtype, "R_RISCV_BRANCH" | "R_RISCV_RVC_BRANCH") {
                        assert!(output.status.success(), "{arch} {rtype}: {output:?}");
                        continue;
                    }
                    assert!(!output.status.success(), "{arch} {rtype} was accepted");
                    assert!(stderr.contains(rtype), "{stderr}");
                    assert!(stderr.contains("preemptible symbol"), "{stderr}");
                }
                // Neither a static executable nor a PIE permits interposing
                // its own definition. These offsets are valid in both.
                for args in [&["-static"][..], &["-pie"]] {
                    let output = link(dir.path(), args, &["input"]);
                    assert!(output.status.success(), "{arch} {rtype}: {output:?}");
                }
                // A partial link preserves the relocation for the final link,
                // where the same binding check still applies.
                assert!(link(dir.path(), &["-r"], &["input"]).status.success());
                std::fs::copy(dir.path().join("out.elf"), dir.path().join("partial.o")).unwrap();
                let output = link(dir.path(), &["-shared"], &["partial"]);
                if matches!(rtype, "R_RISCV_BRANCH" | "R_RISCV_RVC_BRANCH") {
                    assert!(output.status.success(), "{output:?}");
                } else {
                    assert!(
                        !output.status.success(),
                        "{arch} {rtype} partial was accepted"
                    );
                    assert!(String::from_utf8_lossy(&output.stderr).contains("preemptible symbol"));
                }
            }
        }
    }
}

#[test]
fn valid_labels_and_debug_fields_do_not_bypass_later_binding_checks() {
    for arch in ["riscv32", "riscv64"] {
        let Some(dir) = setup(arch) else { continue };
        for (rtype, field) in FORMS {
            // The same export is harmless in debug metadata, then invalid
            // in code. A successful local check also precedes the bad one.
            let source = format!(
                ".section .debug_info,\"\",@progbits\n\
                 .reloc ., R_RISCV_32_PCREL, callee\n.4byte 0\n\
                 .section .text.caller,\"ax\",@progbits\n.option norvc\n\
                 .globl caller\ncaller:\n\
                 .reloc ., R_RISCV_JAL, .Lnext\n.4byte 0x0000006f\n.Lnext:\n\
                 .reloc ., {rtype}, callee\n{field}\nret\n\
                 .globl callee\n.type callee,@function\ncallee: ret\n"
            );
            assert!(compile(dir.path(), arch, "input", &source));
            let output = link(dir.path(), &["-shared"], &["input"]);
            if matches!(rtype, "R_RISCV_BRANCH" | "R_RISCV_RVC_BRANCH") {
                assert!(output.status.success(), "{output:?}");
            } else {
                assert!(!output.status.success(), "{arch} {rtype} was accepted");
                assert!(String::from_utf8_lossy(&output.stderr).contains("preemptible symbol"));
            }
        }
    }
}

fn displacement(rtype: &str, bytes: &[u8]) -> i64 {
    let bits = if bytes.len() == 2 {
        u16::from_le_bytes(bytes.try_into().unwrap()) as u32
    } else {
        u32::from_le_bytes(bytes.try_into().unwrap())
    };
    let (immediate, width) = match rtype {
        "R_RISCV_JAL" => (
            ((bits >> 31) << 20)
                | (((bits >> 12) & 255) << 12)
                | (((bits >> 20) & 1) << 11)
                | (((bits >> 21) & 1023) << 1),
            21,
        ),
        "R_RISCV_BRANCH" => (
            ((bits >> 31) << 12)
                | (((bits >> 7) & 1) << 11)
                | (((bits >> 25) & 63) << 5)
                | (((bits >> 8) & 15) << 1),
            13,
        ),
        "R_RISCV_RVC_BRANCH" => (
            (((bits >> 12) & 1) << 8)
                | (((bits >> 5) & 3) << 6)
                | (((bits >> 2) & 1) << 5)
                | (((bits >> 10) & 3) << 3)
                | (((bits >> 3) & 3) << 1),
            9,
        ),
        "R_RISCV_RVC_JUMP" => (
            (((bits >> 12) & 1) << 11)
                | (((bits >> 8) & 1) << 10)
                | (((bits >> 9) & 3) << 8)
                | (((bits >> 6) & 1) << 7)
                | (((bits >> 7) & 1) << 6)
                | (((bits >> 2) & 1) << 5)
                | (((bits >> 11) & 1) << 4)
                | (((bits >> 3) & 7) << 1),
            12,
        ),
        "R_RISCV_32_PCREL" => (bits, 32),
        _ => unreachable!(),
    };
    ((immediate << (32 - width)) as i32 >> (32 - width)) as i64
}

#[test]
fn locally_bound_fields_keep_their_exact_targets() {
    for arch in ["riscv32", "riscv64"] {
        let Some(dir) = setup(arch) else { continue };
        for (rtype, field) in FORMS {
            for (visibility, flags) in [
                (".hidden callee", &[][..]),
                (".protected callee", &[][..]),
                ("", &["-Bsymbolic"][..]),
                ("", &["-Bsymbolic-functions"][..]),
            ] {
                assert!(compile(
                    dir.path(),
                    arch,
                    "input",
                    &source(rtype, field, visibility)
                ));
                let mut args = vec!["-shared"];
                args.extend(flags);
                let output = link(dir.path(), &args, &["input"]);
                assert!(output.status.success(), "{arch} {rtype}: {output:?}");
                let image = dir.path().join("out.elf");
                let caller = sym_addr(&image, "caller");
                let target = sym_addr(&image, "callee");
                let width = if rtype.contains("RVC") { 2 } else { 4 };
                assert_eq!(
                    displacement(rtype, &read_at_va(&image, caller, width)),
                    target as i64 - caller as i64,
                    "{arch} {rtype} {visibility} {flags:?}"
                );
            }
        }
    }
}

#[test]
fn moving_images_refuse_absolute_targets_but_keep_debug_differences() {
    for arch in ["riscv32", "riscv64"] {
        let Some(dir) = setup(arch) else { continue };
        assert!(compile(
            dir.path(),
            arch,
            "absolute",
            ".globl callee\n.hidden callee\ncallee=0x1010\n"
        ));
        for (rtype, field) in FORMS {
            let source =
                format!(".text\n.globl caller\ncaller:\n.reloc ., {rtype}, callee\n{field}\nret\n");
            assert!(compile(dir.path(), arch, "input", &source));
            for args in [&["-shared"][..], &["-pie"]] {
                let output = link(dir.path(), args, &["input", "absolute"]);
                let stderr = String::from_utf8_lossy(&output.stderr);
                assert!(
                    !output.status.success(),
                    "{arch} {rtype} absolute was accepted"
                );
                assert!(stderr.contains(rtype), "{stderr}");
                assert!(stderr.contains("absolute symbol `callee`"), "{stderr}");
            }
        }
        // Debug offsets are link-time metadata. They do not constrain
        // runtime binding even when naming an absolute or exported symbol.
        for definition in [".globl callee\ncallee=0x1010", ".globl callee\ncallee: ret"] {
            let source = format!(
                ".text\n.globl caller\ncaller: ret\n{definition}\n\
                 .section .debug_info,\"\",@progbits\n\
                 .reloc ., R_RISCV_32_PCREL, callee\n.4byte 0\n"
            );
            assert!(compile(dir.path(), arch, "debug", &source));
            assert!(link(dir.path(), &["-shared"], &["debug"]).status.success());
        }
    }
}

#[test]
fn interleaved_gp_and_tls_deletions_preserve_distinct_pcrel_pairs() {
    for arch in ["riscv32", "riscv64"] {
        let Some(dir) = setup(arch) else { continue };
        assert!(compile(
            dir.path(),
            arch,
            "interleaved",
            r#"
.option norvc
.text
.globl caller
caller:
.option push
.option norelax
 la gp,__global_pointer$
.option pop
first:
 auipc a0,%pcrel_hi(foo)
 lui a2,%tprel_hi(tls)
 add a2,a2,tp,%tprel_add(tls)
second:
 auipc a1,%pcrel_hi(bar)
 lw a0,%pcrel_lo(first)(a0)
 lw a1,%pcrel_lo(second)(a1)
 j check
 lw a2,%tprel_lo(tls)(a2)
check:
 addi a0,a0,-17
 addi a1,a1,-29
 or a0,a0,a1
 snez a0,a0
 li a7,93
 ecall
.section .sdata,"aw"
.globl foo,bar
foo: .word 17
bar: .word 29
.section .tdata,"awT",@progbits
.type tls,@tls_object
tls: .word 42
"#
        ));
        for partial in [false, true] {
            let object = if partial {
                let out = link(dir.path(), &["-r"], &["interleaved"]);
                assert!(out.status.success(), "{out:?}");
                std::fs::rename(dir.path().join("out.elf"), dir.path().join("partial.o")).unwrap();
                "partial"
            } else {
                "interleaved"
            };
            let out = link(dir.path(), &["-static"], &[object]);
            assert!(out.status.success(), "{arch} partial={partial}: {out:?}");
            let image = dir.path().join("out.elf");
            let first = sym_addr(&image, "first");
            assert_eq!(
                first,
                sym_addr(&image, "second"),
                "high parts must both be deleted"
            );
            let code = read_at_va(&image, first, 8);
            let gp = sym_addr(&image, "__global_pointer$");
            for (index, symbol) in ["foo", "bar"].into_iter().enumerate() {
                let instruction =
                    u32::from_le_bytes(code[index * 4..index * 4 + 4].try_into().unwrap());
                assert_eq!(instruction & 0x7f, 3, "expected a load");
                assert_eq!(instruction >> 15 & 31, 3, "expected GP relaxation");
                let address = gp.wrapping_add_signed(i64::from(instruction as i32 >> 20));
                assert_eq!(
                    address,
                    sym_addr(&image, symbol),
                    "{arch} partial={partial} {symbol}"
                );
            }
            let emulator = format!("qemu-{arch}-static");
            if bald_test_support_base::elf_tools::available(&emulator) {
                let result = Command::new(&emulator).arg(&image).output().unwrap();
                assert!(result.status.success(), "{result:?}");
            }
        }
    }
}

#[test]
fn merged_fragment_addends_resolve_pointers_and_instruction_pairs() {
    for arch in ["riscv32", "riscv64"] {
        let Some(dir) = setup(arch) else { continue };
        let field = if arch == "riscv32" { ".word" } else { ".quad" };
        assert!(compile(
            dir.path(),
            arch,
            "merged",
            &format!(
                r#"
.option norvc
.option norelax
.text
.globl caller
caller:
 lui a0,%hi(.rodata.str1.1+20)
 addi a0,a0,%lo(.rodata.str1.1+20)
.Lhigh:
 auipc a1,%pcrel_hi(.rodata.str1.1+20)
 addi a1,a1,%pcrel_lo(.Lhigh)
 ret
.section .rodata.str1.1,"aMS",@progbits,1
.Lstrings:
.asciz "duplicate"
.asciz "duplicate"
.globl merged_target
merged_target: .asciz "target"
.data
.globl pointer
pointer: {field} .rodata.str1.1+20
.globl first_pointer
first_pointer: {field} .rodata.str1.1
"#
            )
        ));
        for partial in [false, true] {
            let object = if partial {
                let out = link(dir.path(), &["-r"], &["merged"]);
                assert!(out.status.success(), "{out:?}");
                std::fs::rename(dir.path().join("out.elf"), dir.path().join("partial.o")).unwrap();
                "partial"
            } else {
                "merged"
            };
            let out = link(dir.path(), &["-static"], &[object]);
            assert!(out.status.success(), "{out:?}");
            let image = dir.path().join("out.elf");
            let target = sym_addr(&image, "merged_target");
            assert_eq!(read_at_va(&image, target, 7), b"target\0");
            let width = if arch == "riscv32" { 4 } else { 8 };
            let pointer = read_at_va(&image, sym_addr(&image, "pointer"), width);
            let mut bytes = [0; 8];
            bytes[..width].copy_from_slice(&pointer);
            assert_eq!(
                u64::from_le_bytes(bytes),
                target,
                "{arch} partial={partial}"
            );
            let pointer = read_at_va(&image, sym_addr(&image, "first_pointer"), width);
            bytes[..width].copy_from_slice(&pointer);
            assert_eq!(
                read_at_va(&image, u64::from_le_bytes(bytes), 10),
                b"duplicate\0"
            );
            let start = sym_addr(&image, "caller");
            let code = read_at_va(&image, start, 16);
            let words: Vec<_> = code
                .as_chunks::<4>()
                .0
                .iter()
                .map(|word| u32::from_le_bytes(*word))
                .collect();
            let address = |high: u32, low: u32| {
                i64::from((high & !4095) as i32) + i64::from(low as i32 >> 20)
            };
            assert_eq!(
                address(words[0], words[1]) as u64,
                target,
                "{arch} absolute pair"
            );
            assert_eq!(
                (start + 8).wrapping_add_signed(address(words[2], words[3])),
                target,
                "{arch} PC-relative pair"
            );
        }
    }
}
