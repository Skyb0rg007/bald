//! Cold-link target arithmetic and binding must survive unusual valid inputs.
#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{
    available, clang_object, read_at_va, readelf_stdout, sym_addr,
};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn clang_ready() -> bool {
    if available("clang") {
        true
    } else {
        eprintln!("skipping: clang required for cross ELF fixtures");
        false
    }
}

fn link(image: &Path, objects: &[&Path], flags: &[&str], threads: &str) -> Output {
    Command::new(bald_executable())
        .env("BALD_CACHE", "off")
        .args(["--no-fork", "-e", "_start", threads])
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}

fn success(output: Output) {
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
}

fn section_address(image: &Path, name: &str) -> u64 {
    let rows = readelf_stdout(&["-SW"], image);
    let row = rows
        .lines()
        .find(|row| row.split_whitespace().any(|s| s == name))
        .unwrap();
    let fields: Vec<_> = row.split_whitespace().collect();
    let at = fields.iter().position(|s| *s == name).unwrap();
    u64::from_str_radix(fields[at + 2], 16).unwrap()
}

#[test]
fn s390x_absolute_globals_keep_their_got_load_in_moving_images() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("get.s"),
        ".text\n.globl _start\n_start: lgrl %r2,value@GOT\n br %r14\n",
        &["--target=s390x-linux-gnu"],
    );
    for absolute in [true, false] {
        let provider = clang_object(
            &t.path("provider.s"),
            if absolute {
                ".globl value\n.hidden value\n.set value,0x2222\n"
            } else {
                ".data\n.globl value\n.hidden value\nvalue: .quad 17\n"
            },
            &["--target=s390x-linux-gnu"],
        );
        for mode in ["-pie", "-shared", "-no-pie"] {
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("image");
                success(link(&image, &[&object, &provider], &[mode], threads));
                let op = read_at_va(&image, sym_addr(&image, "_start"), 2);
                assert_eq!(
                    op,
                    if absolute && mode != "-no-pie" {
                        [0xc4, 0x28]
                    } else {
                        [0xc0, 0x20]
                    }
                );
            }
        }
    }
}

#[test]
fn ppc32_absolute_branches_accept_sign_extended_high_addresses() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for (kind, opcode, mask, bits) in [
        ("R_PPC_ADDR24", 0x48000002u32, 0x03fffffc, 26),
        ("R_PPC_ADDR14", 0x41820002, 0xfffc, 16),
    ] {
        let object = clang_object(
            &t.path("branch.s"),
            &format!(".text\n.globl _start\n_start:\n.reloc .,{kind},value\n.long {opcode}\n"),
            &["--target=powerpc-linux-gnu"],
        );
        for value in [
            -4i64,
            -(1 << (bits - 1)),
            (1 << (bits - 1)) - 4,
            -(1 << (bits - 1)) - 4,
        ] {
            let provider = clang_object(
                &t.path("provider.s"),
                &format!(".globl value\n.set value,{}\n", value as u32),
                &["--target=powerpc-linux-gnu"],
            );
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("image");
                let out = link(&image, &[&object, &provider], &[], threads);
                let valid = value >= -(1 << (bits - 1));
                assert_eq!(out.status.success(), valid, "{kind}/{value}: {out:?}");
                if valid {
                    let word = u32::from_be_bytes(
                        read_at_va(&image, sym_addr(&image, "_start"), 4)
                            .try_into()
                            .unwrap(),
                    );
                    assert_eq!(word, opcode | (value as u32 & mask));
                }
            }
        }
    }
}

fn thumb_branch_target(code: &[u8], pc: u64) -> u64 {
    let hi = u16::from_le_bytes(code[..2].try_into().unwrap()) as u32;
    let lo = u16::from_le_bytes(code[2..4].try_into().unwrap()) as u32;
    let s = hi >> 10 & 1;
    let imm = (s << 24)
        | ((!(lo >> 13 ^ s) & 1) << 23)
        | ((!(lo >> 11 ^ s) & 1) << 22)
        | ((hi & 1023) << 12)
        | ((lo & 2047) << 1);
    let displacement = ((imm << 7) as i32 >> 7) as i64;
    let base = if lo & 0x1000 == 0 {
        (pc + 4) & !3
    } else {
        pc + 4
    };
    base.wrapping_add_signed(displacement)
}

#[test]
fn arm_and_thumb_runtime_weak_calls_reach_the_plt() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    let helper = clang_object(
        &t.path("runtime.s"),
        ".data\n.globl unrelated\nunrelated: .long 17\n",
        &["--target=armv7-linux-gnueabi"],
    );
    let library = t.path("runtime.so");
    output_ok(
        Command::new(reference_lld_path(Flavor::LdLld))
            .arg("-shared")
            .arg(&helper)
            .arg("-o")
            .arg(&library),
        "link runtime provider",
    );
    for thumb in [false, true] {
        let source = if thumb {
            ".syntax unified\n.thumb\n.text\n.globl _start\n.thumb_func\n_start: bl hook\n bx lr\n"
        } else {
            ".text\n.globl _start\n_start: bl hook\n bx lr\n"
        };
        let object = clang_object(
            &t.path("call.s"),
            &format!(
                "{source}.section .rodata\n.globl personality\npersonality: .long 0\n.reloc personality,R_ARM_PREL31,hook\n.weak hook\n.type hook,%function\n"
            ),
            &["--target=armv7-linux-gnueabi"],
        );
        for mode in ["-pie", "-no-pie"] {
            for threads in ["--threads=1", "--threads=4"] {
                for dynamic in [true, false] {
                    let image = t.path("image");
                    success(link(
                        &image,
                        &[&object, &library],
                        &[
                            mode,
                            "--dynamic-linker=/runtime/loader",
                            "-z",
                            if dynamic {
                                "dynamic-undefined-weak"
                            } else {
                                "nodynamic-undefined-weak"
                            },
                        ],
                        threads,
                    ));
                    let pc = sym_addr(&image, "_start") & !1;
                    let code = read_at_va(&image, pc, 4);
                    let personality = sym_addr(&image, "personality");
                    let field =
                        u32::from_le_bytes(read_at_va(&image, personality, 4).try_into().unwrap());
                    let personality_target =
                        personality.wrapping_add_signed(((field << 1) as i32 >> 1) as i64);
                    if dynamic {
                        let target = if thumb {
                            thumb_branch_target(&code, pc)
                        } else {
                            let word = u32::from_le_bytes(code.try_into().unwrap());
                            assert_eq!(word >> 24, 0xeb);
                            pc.wrapping_add_signed((((word << 8) as i32 >> 6) + 8) as i64)
                        };
                        let plt = section_address(&image, ".plt");
                        assert!((plt..plt + 36).contains(&target), "{target:#x} vs {plt:#x}");
                        assert!((plt..plt + 36).contains(&personality_target));
                    } else {
                        assert_eq!(personality_target, 0);
                        assert_eq!(
                            code,
                            if thumb {
                                [0xaf, 0xf3, 0, 0x80]
                            } else {
                                [0, 0xf0, 0x20, 0xe3]
                            }
                        );
                    }
                }
            }
        }
    }
}

fn weak_plt_literal(arch: &str, kind: &str, big: bool, entry: u64) {
    let assembler = format!("{arch}-linux-gnu-as");
    if !available(&assembler) {
        eprintln!("skipping: {assembler} required for PLT literal fixture");
        return;
    }
    let t = TestDir::new();
    let src = t.path("literal.s");
    std::fs::write(&src, format!(".text\n.globl _start\n_start: nop\n.section .rodata\n.globl field\nfield:.long 0\n.reloc field,{kind},hook\n.weak hook\n.type hook,@function\n")).unwrap();
    let object = t.path("literal.o");
    output_ok(
        Command::new(assembler).arg(&src).arg("-o").arg(&object),
        "assemble PLT literal",
    );
    for threads in ["--threads=1", "--threads=4"] {
        for dynamic in [true, false] {
            let image = t.path("image");
            success(link(
                &image,
                &[&object],
                &[
                    "-pie",
                    "--dynamic-linker=/runtime/loader",
                    "-z",
                    if dynamic {
                        "dynamic-undefined-weak"
                    } else {
                        "nodynamic-undefined-weak"
                    },
                ],
                threads,
            ));
            let field = sym_addr(&image, "field");
            let bytes = read_at_va(&image, field, 4).try_into().unwrap();
            let offset = if big {
                i32::from_be_bytes(bytes)
            } else {
                i32::from_le_bytes(bytes)
            };
            let target = (field as u32).wrapping_add_signed(offset) as u64;
            assert_eq!(
                target,
                if dynamic {
                    section_address(&image, ".plt") + entry
                } else {
                    0
                }
            );
        }
    }
}

#[test]
fn m68k_runtime_weak_plt_literals_reach_the_entry() {
    weak_plt_literal("m68k", "R_68K_PLT32", true, 18);
}

#[test]
fn sh4_runtime_weak_plt_literals_reach_the_entry() {
    weak_plt_literal("sh4", "R_SH_PLT32", false, 20);
}

#[test]
fn riscv_pic_direct_relocations_refuse_loader_bound_weak_symbols() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for bits in [32, 64] {
        for (kind, word) in [
            ("R_RISCV_JAL", 0xef),
            ("R_RISCV_BRANCH", 0x63),
            ("R_RISCV_PCREL_HI20", 0x517),
            ("R_RISCV_32_PCREL", 0),
        ] {
            let target = format!("--target=riscv{bits}-linux-gnu");
            let object = clang_object(
                &t.path("direct.s"),
                &format!(
                    ".text\n.globl _start\n_start:\n.reloc .,{kind},hook\n.word {word}\n.weak hook\n.type hook,@function\n"
                ),
                &[&target],
            );
            for threads in ["--threads=1", "--threads=4"] {
                for dynamic in [true, false] {
                    let image = t.path("image");
                    let flags = [
                        "-pie",
                        "--dynamic-linker=/runtime/loader",
                        "-z",
                        if dynamic {
                            "dynamic-undefined-weak"
                        } else {
                            "nodynamic-undefined-weak"
                        },
                    ];
                    let out = link(&image, &[&object], &flags, threads);
                    assert_eq!(out.status.success(), !dynamic, "{kind}/{bits}: {out:?}");
                    if dynamic {
                        assert!(
                            String::from_utf8_lossy(&out.stderr).contains("loader-bound"),
                            "{out:?}"
                        );
                    }
                }
            }
        }
    }
}

fn desc_source(call_first: bool, gap: usize) -> String {
    let call = format!(".reloc .+{},R_RISCV_TLSDESC_CALL,.Ltls\n", 4 + gap);
    format!(
        ".text\n.globl _start\n_start:\n.Ltls:\n.reloc .,R_RISCV_TLSDESC_HI20,hook\n.word 0x517\n.reloc .,R_RISCV_TLSDESC_LOAD_LO12,.Ltls\n.word 0x53583\n{}\n.reloc .,R_RISCV_TLSDESC_ADD_LO12,.Ltls\n.word 0x50513\n.space {gap}\n{}\n.word 0x582e7\n.weak hook\n.type hook,@tls_object\n",
        if call_first { call.as_str() } else { "" },
        if call_first {
            ""
        } else {
            ".reloc .,R_RISCV_TLSDESC_CALL,.Ltls"
        }
    )
}

#[test]
fn riscv_tlsdesc_initial_exec_uses_the_add_site_in_any_record_order() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for gap in [0, 4, 20] {
        let mut expected = None;
        for call_first in [false, true] {
            let object = clang_object(
                &t.path("desc.s"),
                &desc_source(call_first, gap),
                &["--target=riscv64-linux-gnu"],
            );
            for threads in ["--threads=1", "--threads=4"] {
                let image = t.path("image");
                success(link(
                    &image,
                    &[&object],
                    &["-pie", "--dynamic-linker=/runtime/loader"],
                    threads,
                ));
                let start = sym_addr(&image, "_start");
                let code = read_at_va(&image, start, 16 + gap);
                if let Some(ref expected) = expected {
                    assert_eq!(&code, expected);
                } else {
                    expected = Some(code.clone());
                }
                let hi = u32::from_le_bytes(code[8..12].try_into().unwrap()) as i32 & !4095;
                let lo =
                    u32::from_le_bytes(code[12 + gap..16 + gap].try_into().unwrap()) as i32 >> 20;
                let slot = (start + 8).wrapping_add_signed(hi as i64 + lo as i64);
                let records = readelf_stdout(&["-rW"], &image);
                let record = records
                    .lines()
                    .find(|r| r.contains("R_RISCV_TLS_TPREL64"))
                    .unwrap();
                assert_eq!(
                    slot,
                    u64::from_str_radix(record.split_whitespace().next().unwrap(), 16).unwrap()
                );
            }
        }
    }
}

#[test]
fn riscv_tlsdesc_local_exec_checks_the_rounded_high_part() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for offset in [0x7ffff7ffu64, 0x7ffff800, 0x80000000] {
        let source = format!(
            ".text\n.globl _start\n_start:\n.Ltls:\nauipc a0,%tlsdesc_hi(value)\nld a1,%tlsdesc_load_lo(.Ltls)(a0)\naddi a0,a0,%tlsdesc_add_lo(.Ltls)\njalr t0,0(a1),%tlsdesc_call(.Ltls)\n.section .tbss,\"awT\",@nobits\n.zero {offset}\nvalue:.zero 1\n"
        );
        let object = clang_object(&t.path("far.s"), &source, &["--target=riscv64-linux-gnu"]);
        for threads in ["--threads=1", "--threads=4"] {
            let out = link(&t.path("image"), &[&object], &["--no-relax"], threads);
            assert_eq!(
                out.status.success(),
                offset < 0x7ffff800,
                "{offset:#x}: {out:?}"
            );
        }
    }
}

/// Rewrite relocation types in an ELF64 little-endian object's RELA tables.
/// Assemblers before LLVM 22 and binutils 2.46 do not know the psABI v2.40
/// `PCADD` names, and neither accepts a numeric `.reloc` type, so fixtures
/// emit a stand-in type and the record is retyped here.
fn retype_loongarch_relocs(object: &Path, map: &[(u32, u32)]) {
    let mut bytes = std::fs::read(object).unwrap();
    let word = |b: &[u8], at: usize| u64::from_le_bytes(b[at..at + 8].try_into().unwrap());
    let shoff = word(&bytes, 40) as usize;
    let count = u16::from_le_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut rewritten = vec![0; map.len()];
    for i in 0..count {
        let h = shoff + 64 * i;
        if u32::from_le_bytes(bytes[h + 4..h + 8].try_into().unwrap()) != 4 {
            continue;
        }
        let (offset, size) = (word(&bytes, h + 24) as usize, word(&bytes, h + 32) as usize);
        for rela in (offset..offset + size).step_by(24) {
            let info = rela + 8;
            let rtype = u32::from_le_bytes(bytes[info..info + 4].try_into().unwrap());
            if let Some(at) = map.iter().position(|&(from, _)| from == rtype) {
                bytes[info..info + 4].copy_from_slice(&map[at].1.to_le_bytes());
                rewritten[at] += 1;
            }
        }
    }
    assert!(rewritten.iter().all(|&n| n == 1), "{map:?}: {rewritten:?}");
    std::fs::write(object, &bytes).unwrap();
}

#[test]
fn loongarch_pcadd_checks_high_part_carry_before_truncation() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    // R_LARCH_PCALA_HI20/LO12 (71/72) stand in for R_LARCH_PCADD_HI20/LO12
    // (128/129); the low record names `.Lhi`, the high instruction's anchor.
    let object = clang_object(
        &t.path("pair.s"),
        ".text\n.globl _start\n_start:\n.Lhi:\n.reloc .,R_LARCH_PCALA_HI20,value\n.word 0x1c000004\n.reloc .,R_LARCH_PCALA_LO12,.Lhi\n.word 0x02c00084\n",
        &["--target=loongarch64-linux-gnu"],
    );
    retype_loongarch_relocs(&object, &[(71, 128), (72, 129)]);
    for delta in [-0x80000800i64, -0x80000801, 0x7ffff7ff, 0x7ffff800] {
        let def = format!("--defsym=value=_start+({delta})");
        let valid = (-0x80000800..0x7ffff800).contains(&delta);
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            let out = link(&image, &[&object], &["--no-relax", &def], threads);
            assert_eq!(out.status.success(), valid, "{delta:#x}: {out:?}");
            if valid {
                let pc = sym_addr(&image, "_start");
                let bytes = read_at_va(&image, pc, 8);
                let high = u32::from_le_bytes(bytes[..4].try_into().unwrap());
                let low = u32::from_le_bytes(bytes[4..].try_into().unwrap());
                let reconstructed = (((high >> 5) as i32) << 12) as i64
                    + (((low >> 10 & 4095) as i32) << 20 >> 20) as i64;
                assert_eq!(
                    pc.wrapping_add_signed(reconstructed),
                    sym_addr(&image, "value")
                );
            }
        }
    }
}

fn set_olo_secondary(object: &Path, secondary: i32) {
    let mut bytes = std::fs::read(object).unwrap();
    let shoff = u64::from_be_bytes(bytes[40..48].try_into().unwrap()) as usize;
    let count = u16::from_be_bytes(bytes[60..62].try_into().unwrap()) as usize;
    for i in 0..count {
        let h = shoff + 64 * i;
        if u32::from_be_bytes(bytes[h + 4..h + 8].try_into().unwrap()) == 4 {
            let offset = u64::from_be_bytes(bytes[h + 24..h + 32].try_into().unwrap()) as usize;
            let word = (secondary as u32) << 8 | 33;
            bytes[offset + 12..offset + 16].copy_from_slice(&word.to_be_bytes());
            std::fs::write(object, &bytes).unwrap();
            return;
        }
    }
    panic!("fixture has no relocation table");
}

#[test]
fn sparc_olo10_checks_signed_secondary_addend_and_low_part_sum() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for (secondary, low) in [
        (4095, 0),
        (4096, 0),
        (-4096, 0),
        (-4097, 0),
        (4095, 1),
        (-4097, 1),
    ] {
        let object = clang_object(
            &t.path("olo.s"),
            &format!(
                ".text\n.globl _start\n_start:\n.reloc .,R_SPARC_OLO10,value\n.word 0x90102000\n.globl value\n.set value,{low}\n"
            ),
            &["--target=sparc64-linux-gnu"],
        );
        set_olo_secondary(&object, secondary);
        let valid = (-4096..4096).contains(&(secondary + low));
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            let out = link(&image, &[&object], &[], threads);
            assert_eq!(out.status.success(), valid, "{secondary}/{low}: {out:?}");
            if valid {
                let word = u32::from_be_bytes(
                    read_at_va(&image, sym_addr(&image, "_start"), 4)
                        .try_into()
                        .unwrap(),
                );
                assert_eq!(word, 0x90102000 | ((secondary + low) as u32 & 8191));
            }
        }
    }
}

#[test]
fn arm_defined_zero_is_a_thunk_target_but_undefined_weak_falls_through() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for weak in [false, true] {
        let object = clang_object(
            &t.path("zero.s"),
            &format!(
                ".syntax unified\n.arch armv7-a\n.thumb\n.section .caller,\"ax\"\n.globl _start\n.thumb_func\n_start: b.w target\n bx lr\n{}\n",
                if weak {
                    ".weak target"
                } else {
                    ".arm\n.section .zero,\"ax\"\n.globl target\n.type target,%function\ntarget: bx lr"
                }
            ),
            &["--target=armv7-linux-gnueabihf"],
        );
        let script = t.path("zero.ld");
        std::fs::write(
            &script,
            "SECTIONS { .zero 0 : { *(.zero) } .caller 0x10000 : { *(.caller) } }",
        )
        .unwrap();
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            success(link(
                &image,
                &[&object],
                &["-T", script.to_str().unwrap()],
                threads,
            ));
            let pc = sym_addr(&image, "_start") & !1;
            let code = read_at_va(&image, pc, 4);
            if weak {
                assert_eq!(code, [0xaf, 0xf3, 0x00, 0x80]);
            } else {
                assert_eq!(sym_addr(&image, "target"), 0);
                let thunk = thumb_branch_target(&code, pc);
                assert_ne!(thunk, 0);
                let bytes = read_at_va(&image, thunk, 16);
                let delta = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
                assert_eq!((thunk as u32 + 16).wrapping_add(delta), 0);
            }
        }
    }
}

#[test]
fn arm_erratum_veneers_stop_the_preceding_unwind_description() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("unwind.s"),
        ".syntax unified\n.arch armv7-a\n.fpu vfpv3-d16\n.text\n.arm\n.globl _start\n.type _start,%function\n_start:\n.fnstart\n.save {r4,lr}\nvmul.f32 s0,s1,s2\nvldr s1,[r0,#8]\nbx lr\n.fnend\n",
        &["--target=armv7-linux-gnueabihf"],
    );
    for merge in ["--merge-exidx-entries", "--no-merge-exidx-entries"] {
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("image");
            success(link(
                &image,
                &[&object],
                &[
                    "--vfp11-denorm-fix=scalar",
                    "--unresolved-symbols=ignore-all",
                    merge,
                ],
                threads,
            ));
            let start = sym_addr(&image, "_start");
            let insn = u32::from_le_bytes(read_at_va(&image, start, 4).try_into().unwrap());
            assert_eq!(insn >> 24, 0xea, "VFP instruction must branch to a veneer");
            let delta = (((insn << 8) as i32) >> 6) as i64;
            let stub = start.wrapping_add_signed(delta + 8);
            let table = section_address(&image, ".ARM.exidx");
            let rows = readelf_stdout(&["-uW"], &image);
            assert!(rows.contains("cantunwind"), "{rows}");
            let sections = readelf_stdout(&["-SW"], &image);
            let fields: Vec<_> = sections
                .lines()
                .find(|line| line.contains(".ARM.exidx"))
                .unwrap()
                .split_whitespace()
                .collect();
            let index = fields
                .iter()
                .position(|field| *field == ".ARM.exidx")
                .unwrap();
            let hex = |at| usize::from_str_radix(fields[at], 16).unwrap();
            let bytes = std::fs::read(&image).unwrap();
            let entries = &bytes[hex(index + 3)..hex(index + 3) + hex(index + 4)];
            let mut at = table;
            let mut found = false;
            for words in entries.as_chunks::<8>().0 {
                let offset = u32::from_le_bytes(words[..4].try_into().unwrap());
                let function = at.wrapping_add_signed((((offset << 1) as i32) >> 1) as i64);
                if function == stub {
                    assert_eq!(&words[4..], &1u32.to_le_bytes());
                    found = true;
                    break;
                }
                at += 8;
            }
            assert!(found, "no CANTUNWIND for veneer {stub:#x}: {rows}");
        }
    }
}

#[test]
fn generic_relative_words_refuse_loader_bound_weak_symbols_in_pie() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for (triple, rtype) in [
        ("i386-linux-gnu", "R_386_PC32"),
        ("armv7-linux-gnueabihf", "R_ARM_REL32"),
        ("s390x-linux-gnu", "R_390_PC32"),
        ("sparc64-linux-gnu", "R_SPARC_DISP32"),
        ("powerpc-linux-gnu", "R_PPC_REL32"),
        ("loongarch64-linux-gnu", "R_LARCH_32_PCREL"),
    ] {
        let object = clang_object(
            &t.path("weak.s"),
            &format!(
                ".data\n.globl _start\n_start:\n.reloc ., {rtype}, missing\n.long 0\n.weak missing\n"
            ),
            &[&format!("--target={triple}")],
        );
        for threads in ["--threads=1", "--threads=4"] {
            let out = link(
                &t.path("image"),
                &[&object],
                &["-pie", "--dynamic-linker=/lib/ld.so"],
                threads,
            );
            if triple.starts_with("i386") || triple.starts_with("powerpc-") {
                // i386 and PPC32 have loader-supported dynamic displacements.
                // GNU ld emits R_386_PC32 / R_PPC_REL32 for these weak refs.
                assert!(out.status.success(), "{triple}: {out:?}");
                assert!(readelf_stdout(&["-rW"], &t.path("image")).contains(rtype));
                continue;
            }
            assert!(
                !out.status.success(),
                "{triple}: link must refuse an unfixable runtime displacement"
            );
            assert!(
                String::from_utf8_lossy(&out.stderr).contains("loader-bound weak"),
                "{triple}: {out:?}"
            );
            success(link(
                &t.path("image"),
                &[&object],
                &["-static", "-no-pie", "--image-base=0x10000"],
                threads,
            ));
        }
    }
}

#[test]
/// PREL16/PREL32 are signed in both drivers, as GNU ld and LLD 23 check them
/// (LLD 18 also took values up to the unsigned maximum).
fn aarch64_prel_unsigned_positive_values_are_refused_by_both_drivers() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    let lld = t.path("ld.lld");
    std::os::unix::fs::symlink(bald_executable(), &lld).unwrap();
    for (rtype, width, value) in [
        ("R_AARCH64_PREL16", 2, 0x9000u64),
        ("R_AARCH64_PREL32", 4, 0x90000000),
    ] {
        let object = clang_object(
            &t.path("prel.s"),
            &format!(
                ".data\n.globl _start\n_start:\n.reloc ., {rtype}, high\n.zero {width}\n.globl high\n.set high,{value}\n"
            ),
            &["--target=aarch64-linux-gnu"],
        );
        let script = t.path("prel.ld");
        std::fs::write(&script, "SECTIONS { .data 0x1000 : { *(.data) } }").unwrap();
        for linker in [bald_executable(), lld.clone()] {
            let image = t.path("prel");
            let out = Command::new(linker)
                .env("BALD_CACHE", "off")
                .args(["--no-fork", "-T"])
                .arg(&script)
                .arg(&object)
                .arg("-o")
                .arg(&image)
                .output()
                .unwrap();
            assert!(!out.status.success(), "{rtype}: {out:?}");
        }
    }
}

#[test]
fn aarch64_executable_tls_ie_nonzero_addends_are_diagnosed() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    let object = clang_object(
        &t.path("tls-addend.s"),
        ".text\n.globl _start\n_start:\n.reloc .,R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,tv+8\nadrp x0,0\n.reloc .,R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,tv+8\nldr x1,[x0]\nret\n.section .tdata,\"awT\",@progbits\n.globl tv\n.type tv,@tls_object\ntv: .quad 1,2\n",
        &["--target=aarch64-linux-gnu"],
    );
    let out = link(&t.path("tls"), &[&object], &[], "--threads=1");
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("symbol plus addend"),
        "{out:?}"
    );
    success(link(
        &t.path("tls.so"),
        &[&object],
        &["-shared"],
        "--threads=1",
    ));
}

#[test]
fn ppc64_toc_words_ignore_the_encoded_symbol_in_both_byte_orders() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for (triple, big) in [
        ("powerpc64le-linux-gnu", false),
        ("powerpc64-linux-gnu", true),
    ] {
        let object = clang_object(
            &t.path("toc.s"),
            ".abiversion 2\n.text\n.globl _start\n_start: blr\n.data\n.globl records\nrecords:\n.reloc .,R_PPC64_TOC,other+8\n.quad 0\n.reloc .,R_PPC64_TOC\n.quad 0\n.globl other\nother: .quad 0\n",
            &[&format!("--target={triple}")],
        );
        for mode in ["-no-pie", "-shared"] {
            let image = t.path("toc");
            success(link(&image, &[&object], &[mode], "--threads=1"));
            let toc = sym_addr(&image, ".TOC.");
            if mode == "-no-pie" {
                let words = read_at_va(&image, sym_addr(&image, "records"), 16);
                for (index, expected) in [toc + 8, toc].into_iter().enumerate() {
                    let bytes = words[index * 8..index * 8 + 8].try_into().unwrap();
                    let value = if big {
                        u64::from_be_bytes(bytes)
                    } else {
                        u64::from_le_bytes(bytes)
                    };
                    assert_eq!(value, expected, "{triple}");
                }
            } else {
                let rows = readelf_stdout(&["-rW"], &image);
                let values: Vec<_> = rows
                    .lines()
                    .filter(|line| line.contains("R_PPC64_RELATIVE"))
                    .map(|line| {
                        u64::from_str_radix(line.split_whitespace().last().unwrap(), 16).unwrap()
                    })
                    .collect();
                assert_eq!(values, [toc + 8, toc], "{rows}");
            }
        }
    }
}

#[test]
fn thumb_conditional_branches_get_reachable_state_changing_and_far_thunks() {
    if !clang_ready() {
        return;
    }
    let t = TestDir::new();
    for thumb in [false, true] {
        let state = if thumb { ".thumb\n.thumb_func" } else { ".arm" };
        let object = clang_object(
            &t.path("conditional.s"),
            &format!(
                ".syntax unified\n.arch armv7-a\n.thumb\n.section .caller,\"ax\"\n.globl _start\n.thumb_func\n_start: beq.w target\n bx lr\n.section .target,\"ax\"\n.globl target\n.type target,%function\n{state}\ntarget: bx lr\n"
            ),
            &["--target=armv7-linux-gnueabihf"],
        );
        let script = t.path("conditional.ld");
        std::fs::write(
            &script,
            format!(
                "SECTIONS {{ .caller 0x10000 : {{ *(.caller) }} .target {} : {{ *(.target) }} }}",
                if thumb { "0x300000" } else { "0x10100" }
            ),
        )
        .unwrap();
        for threads in ["--threads=1", "--threads=4"] {
            let image = t.path("conditional");
            success(link(
                &image,
                &[&object],
                &["-T", script.to_str().unwrap()],
                threads,
            ));
            let pc = sym_addr(&image, "_start") & !1;
            let code = read_at_va(&image, pc, 4);
            let lo = u16::from_le_bytes(code[..2].try_into().unwrap()) as u32;
            let hi = u16::from_le_bytes(code[2..].try_into().unwrap()) as u32;
            assert_eq!(lo & 0x3c0, 0, "EQ condition must survive");
            let imm = ((lo >> 10 & 1) << 20)
                | ((hi >> 11 & 1) << 19)
                | ((hi >> 13 & 1) << 18)
                | ((lo & 63) << 12)
                | ((hi & 2047) << 1);
            let displacement = ((imm << 11) as i32 >> 11) as i64;
            let thunk = (pc + 4).wrapping_add_signed(displacement);
            let bytes = read_at_va(&image, thunk, 16);
            let delta = u32::from_le_bytes(bytes[12..16].try_into().unwrap());
            assert_eq!(
                (thunk as u32 + 16).wrapping_add(delta),
                sym_addr(&image, "target") as u32 | u32::from(thumb)
            );
        }
    }
}
