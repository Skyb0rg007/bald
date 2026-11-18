//! Checked AArch64 fragments must reject values that would change the address.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture {
    dir: tempfile::TempDir,
    target: &'static str,
}

#[test]
fn prel_g3_selects_the_opcode_and_complements_negative_immediates() {
    for (target, qemu) in [("aarch64", "qemu-aarch64-static"), ("aarch64_be", "qemu-aarch64_be-static")] {
        let Some(t) = Fixture::new(target) else { continue };
        for backward in [false, true] {
            for opcode in ["movz", "movn"] {
                let before = if backward { "target: .word 37\n" } else { "" };
                let after = if backward { "" } else { "target: .word 37\n" };
                let object = t.object(
                    "prel-g3",
                    &format!(
                        ".text\n{before}.globl _start\n_start:\n\
                         {opcode} x0, #:prel_g3:target\n\
                         movk x0, #:prel_g2_nc:target+4\n\
                         movk x0, #:prel_g1_nc:target+8\n\
                         movk x0, #:prel_g0_nc:target+12\n\
                         adr x1,_start\nadd x1,x1,x0\nldr w0,[x1]\nmov x8,#93\nsvc #0\n{after}\
                         .section .note.GNU-stack,\"\",@progbits\n"
                    ),
                );
                for mode in ["--personality=gnu", "--personality=lld"] {
                    for partial in [false, true] {
                        let input = if partial {
                            let out = t.link("partial.o", &[&object], &[mode, "-r"]);
                            assert!(out.status.success(), "{out:?}");
                            t.path("partial.o")
                        } else {
                            object.clone()
                        };
                        let out = t.link("g3", &[&input], &[mode, "-static"]);
                        assert!(out.status.success(), "{out:?}");
                        assert_eq!(t.word("g3"), if backward { 0x92e00000 } else { 0xd2e00000 });
                        if available(qemu) {
                            let out = Command::new(qemu).arg(t.path("g3")).output().unwrap();
                            assert_eq!(out.status.code(), Some(37), "{target} {mode} {opcode} backward={backward}");
                        }
                    }
                }
            }
        }
    }
}

impl Fixture {
    fn new(target: &'static str) -> Option<Self> {
        if !available("clang") || !available(readelf()) {
            eprintln!("skip: clang or readelf unavailable");
            return None;
        }
        let t = Self { dir: tempfile::tempdir().unwrap(), target };
        if !t.assemble("probe", ".text\nnop\n").status.success() {
            eprintln!("skip: clang {target} assembler unavailable");
            return None;
        }
        Some(t)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.dir.path().join(name)
    }

    fn assemble(&self, name: &str, source: &str) -> Output {
        bald_test_support_incremental::assemble(self.dir.path(), &format!("{}-linux-gnu", self.target), name, source)
    }

    fn object(&self, name: &str, source: &str) -> PathBuf {
        let out = self.assemble(name, source);
        assert!(out.status.success(), "{out:?}");
        self.path(&format!("{name}.o"))
    }

    fn link(&self, name: &str, inputs: &[&Path], flags: &[&str]) -> Output {
        Command::new(bald_executable())
            .args(flags)
            .args(["--no-fork", "--threads=1"])
            .env("BALD_CACHE", "0")
            .args(inputs)
            .arg("-o")
            .arg(self.path(name))
            .output()
            .unwrap()
    }

    fn word(&self, image: &str) -> u32 {
        let image = self.path(image);
        u32::from_le_bytes(read_at_va(&image, sym_addr(&image, "_start"), 4).try_into().unwrap())
    }
}

#[test]
fn checked_movw_fragments_validate_the_entire_symbol_plus_addend() {
    for target in ["aarch64", "aarch64_be"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        for part in 0..3 {
            let limit = 1i64 << (16 * (part + 1));
            for (value, addend) in [(0, 0), (limit - 1, 0), (limit, -1), (limit - 1, 1), (limit, 0), (0, -1)] {
                let object = t.object("input", &format!(
                    ".text\n.globl _start\n_start:\n.reloc .,R_AARCH64_MOVW_UABS_G{part},value+({addend})\nmovz x0,0,lsl {}\n",16 * part));
                let provider = t.object("provider", &format!(".globl value\n.set value,{value}\n"));
                let effective = value + addend;
                let valid = (0..limit).contains(&effective);
                for partial in [false, true] {
                    let input = if partial {
                        let out = t.link("partial.o", &[&object, &provider], &["-r"]);
                        assert!(out.status.success(), "{out:?}");
                        vec![t.path("partial.o")]
                    } else {
                        vec![object.clone(), provider.clone()]
                    };
                    let out = t.link("exe", &input.iter().map(PathBuf::as_path).collect::<Vec<_>>(), &[]);
                    assert_eq!(
                        out.status.success(),
                        valid,
                        "{target} G{part} S={value} A={addend} partial={partial}: {out:?}"
                    );
                    if valid {
                        let original = 0xd2800000 | (part as u32) << 21;
                        assert_eq!(t.word("exe"), original | ((effective >> (16 * part)) as u32 & 65535) << 5);
                    } else {
                        assert!(String::from_utf8_lossy(&out.stderr).contains("range"), "{out:?}");
                    }
                }
            }
        }
    }
}

#[test]
fn unchecked_movw_fragments_keep_truncation_and_all_instruction_bits() {
    for target in ["aarch64", "aarch64_be"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        for (part, suffix) in [(0, "_NC"), (1, "_NC"), (2, "_NC"), (3, "")] {
            for value in [-1i64, 0x1234_5678_9abc_def0] {
                let object = t.object("input", &format!(
                    ".text\n.globl _start\n_start:\n.reloc .,R_AARCH64_MOVW_UABS_G{part}{suffix},value\nmovk x17,0,lsl {}\n",16 * part));
                let provider = t.object("provider", &format!(".globl value\n.set value,{value}\n"));
                let out = t.link("exe", &[&object, &provider], &[]);
                assert!(out.status.success(), "{out:?}");
                let original = 0xf2800011 | (part as u32) << 21;
                assert_eq!(t.word("exe"), original | ((value >> (16 * part)) as u32 & 65535) << 5);
            }
        }
    }
}

#[test]
fn scaled_load_store_fields_check_alignment_after_adding_the_addend() {
    for target in ["aarch64", "aarch64_be"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        for (bits, shift, instruction, opcode) in [
            (16, 1, "ldrh w17,[x3]", 0x79400071),
            (32, 2, "ldr w17,[x3]", 0xb9400071),
            (64, 3, "ldr x17,[x3]", 0xf9400071),
            (128, 4, "ldr q17,[x3]", 0x3dc00071),
        ] {
            let scale = 1 << shift;
            for (value, addend) in [
                (0, 0),
                (4096 - scale, 0),
                (1i64 << 40, scale),
                (-scale, 0),
                (scale - 1, 1),
                (0, scale / 2),
                (scale, -1),
                (-scale, 1),
            ] {
                let object = t.object("input", &format!(
                    ".text\n.globl _start\n_start:\n.reloc .,R_AARCH64_LDST{bits}_ABS_LO12_NC,value+({addend})\n{instruction}\n"));
                let provider = t.object("provider", &format!(".globl value\n.set value,{value}\n"));
                let effective = value + addend;
                let out = t.link("exe", &[&object, &provider], &[]);
                assert_eq!(
                    out.status.success(),
                    effective & (scale - 1) == 0,
                    "{target} {bits} S={value} A={addend}: {out:?}"
                );
                if out.status.success() {
                    assert_eq!(t.word("exe"), opcode | (((effective & 4095) >> shift) as u32) << 10);
                } else {
                    assert!(String::from_utf8_lossy(&out.stderr).contains("aligned"), "{out:?}");
                }
            }
        }
    }
}

#[test]
fn got_and_tls_slot_addends_match_reference_in_final_and_partial_links() {
    use bald_test_support_lld::{Flavor, reference_lld};

    for target in ["aarch64", "aarch64_be"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        let script = t.path("got.lds");
        std::fs::write(
            &script,
            "SECTIONS { . = 0x10000; .text : { *(.text) } . = 0x20000; \
             .got : { got_begin = .; *(.got) } . = 0x30000; \
             .tdata : { *(.tdata) } .data : { *(.data) } }",
        )
        .unwrap();
        for (relocation, instruction, tls, kind) in [
            ("ADR_GOT_PAGE", "adrp x3,0", false, 0),
            ("LD64_GOT_LO12_NC", "ldr x3,[x3]", false, 1),
            ("GOT_LD_PREL19", "ldr x3,0", false, 2),
            ("LD64_GOTPAGE_LO15", "ldr x3,[x3]", false, 1),
            ("TLSIE_ADR_GOTTPREL_PAGE21", "adrp x3,0", true, 0),
            ("TLSIE_LD64_GOTTPREL_LO12_NC", "ldr x3,[x3]", true, 1),
            ("TLSDESC_ADR_PAGE21", "adrp x3,0", true, 0),
            ("TLSDESC_LD64_LO12", "ldr x3,[x3]", true, 1),
            ("TLSDESC_ADD_LO12", "add x3,x3,0", true, 3),
        ] {
            for addend in [-8i64, 0, 1, 8, 4096] {
                if relocation == "LD64_GOTPAGE_LO15" && addend < 0 {
                    continue; // This form cannot address below the GOT's page.
                }
                let symbol = if tls { "tls" } else { "value" };
                // Allocate the descriptor even when testing a later instruction.
                let prefix = if relocation.starts_with("TLSDESC") {
                    ".reloc .,R_AARCH64_TLSDESC_ADR_PAGE21,tls\nadrp x0,0\n"
                } else {
                    ""
                };
                let object = t.object(
                    "got-input",
                    &format!(
                        ".text\n{prefix}.globl _start\n_start:\n\
                     .reloc .,R_AARCH64_{relocation},{symbol}+({addend})\n{instruction}\n\
                     .data\n.globl value\nvalue: .quad 42\n\
                     .section .tdata,\"awT\",@progbits\n.globl tls\n.type tls,@tls_object\ntls: .quad 7\n"
                    ),
                );
                for partial in [false, true] {
                    let input = if partial {
                        let out = t.link("got-partial.o", &[&object], &["-flavor", "gnu", "-r"]);
                        assert!(out.status.success(), "{out:?}");
                        t.path("got-partial.o")
                    } else {
                        object.clone()
                    };
                    let flags = ["-shared", "--no-relax", "-T", script.to_str().unwrap()];
                    let out = t.link("got-bald", &[&input], &[&["-flavor", "gnu"][..], &flags[..]].concat());
                    let reference = reference_lld(Flavor::LdLld)
                        .args(flags)
                        .arg(&input)
                        .arg("-o")
                        .arg(t.path("got-lld"))
                        .output()
                        .unwrap();
                    let valid = match kind {
                        1 => addend & 7 == 0,
                        2 => addend & 3 == 0,
                        _ => true,
                    };
                    // Both links use LLD's GOT and descriptor addend rules.
                    for (result, valid) in [(&out, valid), (&reference, valid)] {
                        assert_eq!(result.status.success(), valid, "{relocation} {addend}: {result:?}");
                    }
                    for name in ["got-bald", "got-lld"] {
                        if !valid {
                            continue;
                        }
                        let image = t.path(name);
                        let place = sym_addr(&image, "_start");
                        // GNU reserves GOT[0]; LLD may start with the first slot.
                        // The dynamic relocation identifies the actual slot in each image.
                        let dynamic = readelf_stdout(&["-Wr"], &image);
                        let slot = dynamic
                            .lines()
                            .find_map(|line| {
                                let columns: Vec<_> = line.split_whitespace().collect();
                                (columns.get(4).copied() == Some(symbol))
                                    .then(|| u64::from_str_radix(columns[0], 16).ok())
                                    .flatten()
                            })
                            .expect("symbol's dynamic GOT slot")
                            .wrapping_add_signed(addend);
                        let word = u32::from_le_bytes(read_at_va(&image, place, 4).try_into().unwrap());
                        let actual = match kind {
                            0 => {
                                let imm = ((word >> 29) & 3) | ((word >> 5) & 0x7ffff) << 2;
                                let pages = (imm as i32) << 11 >> 11;
                                (place & !4095).wrapping_add_signed(i64::from(pages) << 12)
                            }
                            1 => (word >> 10 & 4095) as u64 * 8,
                            2 => place.wrapping_add_signed(i64::from((word as i32) << 8 >> 13) * 4),
                            _ => (word >> 10 & 4095) as u64,
                        };
                        let expected = match kind {
                            0 => slot & !4095,
                            1 if relocation == "LD64_GOTPAGE_LO15" => slot - (sym_addr(&image, "got_begin") & !4095),
                            1 | 3 => slot & 4095,
                            _ => slot,
                        };
                        assert_eq!(actual, expected, "{target} {name} {relocation} {addend} partial={partial}");
                    }
                }
            }
        }
    }
}

#[test]
fn kept_traditional_tls_movw_can_end_its_section() {
    if !available("aarch64-linux-gnu-ld") {
        eprintln!("skipping: no GNU AArch64 linker for traditional TLS comparison");
        return;
    }
    for target in ["aarch64", "aarch64_be"] {
        let Some(t) = Fixture::new(target) else {
            continue;
        };
        for prefix in ["", "nop\n"] {
            let object = t.object(
                "tls-movw",
                &format!(
                    ".text\n{prefix}.globl _start\n_start:\n\
                 .reloc .,R_AARCH64_TLSGD_MOVW_G1,tv\nmovz x5,#0xabcd,lsl #16\n\
                 .section .tdata,\"awT\",@progbits\n.globl tv\n.type tv,@tls_object\ntv: .quad 7\n"
                ),
            );
            for partial in [false, true] {
                let input = if partial {
                    let out = t.link("tls-partial.o", &[&object], &["-r"]);
                    assert!(out.status.success(), "{out:?}");
                    t.path("tls-partial.o")
                } else {
                    object.clone()
                };
                let out = t.link("tls-bald", &[&input], &["-shared", "--no-relax"]);
                assert!(out.status.success(), "{target} partial={partial}: {out:?}");
                let reference = Command::new("aarch64-linux-gnu-ld")
                    .args(["-shared", if target == "aarch64_be" { "-EB" } else { "-EL" }])
                    .arg(&input)
                    .arg("-o")
                    .arg(t.path("tls-gnu"))
                    .output()
                    .unwrap();
                assert!(reference.status.success(), "{reference:?}");
                assert_eq!(t.word("tls-bald"), 0xd2a0_0005);
                assert_eq!(t.word("tls-bald"), t.word("tls-gnu"));
            }
        }
    }
}
