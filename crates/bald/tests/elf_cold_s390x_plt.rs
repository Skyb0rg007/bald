#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::{TestDir, output_ok};
use bald_test_support_base::elf_tools::{
    available, clang_object, read_at_va, readelf_stdout, sym_addr,
};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::process::Command;

#[test]
fn s390x_weak_plt_literals_and_short_calls_use_the_allocated_entry() {
    if !available("clang") {
        eprintln!("skipping: clang required for s390x PLT references");
        return;
    }
    let t = TestDir::new();
    let helper = clang_object(
        &t.path("helper.c"),
        "int unrelated = 17;",
        &["--target=s390x-linux-gnu"],
    );
    let library = t.path("helper.so");
    output_ok(
        Command::new(reference_lld_path(Flavor::LdLld))
            .arg("-shared")
            .arg(&helper)
            .arg("-o")
            .arg(&library),
        "s390x runtime provider",
    );
    for section in [".text", ".rodata", ".data"] {
        for (kind, width, doubled, got_relative) in [
            ("R_390_PLT16DBL", 2, true, false),
            ("R_390_PLT24DBL", 4, true, false),
            ("R_390_PLT32DBL", 4, true, false),
            ("R_390_PLT32", 4, false, false),
            ("R_390_PLT64", 8, false, false),
            ("R_390_PLTOFF16", 2, false, true),
            ("R_390_PLTOFF32", 4, false, true),
            ("R_390_PLTOFF64", 8, false, true),
        ] {
            let data = if width == 2 {
                ".short 0"
            } else if width == 4 {
                ".long 0"
            } else {
                ".quad 0"
            };
            let flags = if section == ".text" {
                "ax"
            } else if section == ".data" {
                "aw"
            } else {
                "a"
            };
            let object = clang_object(
                &t.path("reference.s"),
                &format!(
                    ".text\n.globl get\nget: br %r14\n.section {section},\"{flags}\",@progbits\n.balign 8\n.globl field\nfield: {data}\n.reloc field,{kind},hook+2\n.weak hook\n.type hook,@function\n.data\n.quad _GLOBAL_OFFSET_TABLE_\n"
                ),
                &["--target=s390x-linux-gnu"],
            );
            for mode in ["-pie", "-no-pie", "-shared"] {
                for threads in ["--threads=1", "--threads=4"] {
                    for dynamic in [true, false] {
                        // Short local references to absolute zero can overflow;
                        // the wide controls verify local binding independently.
                        if !dynamic && (width == 2 || kind == "R_390_PLT24DBL") {
                            continue;
                        }
                        let image = t.path("image");
                        output_ok(
                            Command::new(bald_executable())
                                .env("BALD_CACHE", "off")
                                .args([
                                    "--no-fork",
                                    mode,
                                    threads,
                                    "-e",
                                    "get",
                                    "--dynamic-linker=/runtime/loader",
                                    "-z",
                                    if dynamic {
                                        "dynamic-undefined-weak"
                                    } else {
                                        "nodynamic-undefined-weak"
                                    },
                                ])
                                .arg(&object)
                                .arg(&library)
                                .arg("-o")
                                .arg(&image),
                            "s390x weak PLT reference",
                        );
                        let field = sym_addr(&image, "field");
                        let bytes = read_at_va(&image, field, width);
                        let value = match width {
                            2 => i16::from_be_bytes(bytes.try_into().unwrap()) as i64,
                            4 if kind == "R_390_PLT24DBL" => {
                                let word = u32::from_be_bytes([0, bytes[0], bytes[1], bytes[2]]);
                                (word << 8) as i32 as i64 >> 8
                            }
                            4 => i32::from_be_bytes(bytes.try_into().unwrap()) as i64,
                            _ => i64::from_be_bytes(bytes.try_into().unwrap()),
                        };
                        let base = if got_relative {
                            sym_addr(&image, "_GLOBAL_OFFSET_TABLE_")
                        } else {
                            field
                        };
                        let target = base
                            .wrapping_add_signed(value * if doubled { 2 } else { 1 })
                            .wrapping_sub(2);
                        let records = readelf_stdout(&["-rW"], &image);
                        let hook = records.lines().find(|line| {
                            line.contains("JMP_SLOT")
                                && line.split_whitespace().nth(4) == Some("hook")
                        });
                        if let Some(hook) = hook {
                            let got =
                                u64::from_str_radix(hook.split_whitespace().next().unwrap(), 16)
                                    .unwrap();
                            // The sole import gets the first entry after the 48-byte header;
                            // its lazy GOT slot points to that header.
                            let lazy =
                                u64::from_be_bytes(read_at_va(&image, got, 8).try_into().unwrap());
                            assert_eq!(
                                target,
                                lazy + 48,
                                "{section}/{kind}/{mode}/{threads}/{dynamic}"
                            );
                        } else {
                            assert_eq!(target, 0, "locally bound weak PLT reference");
                        }
                        let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                        for row in symbols
                            .lines()
                            .filter(|line| line.split_whitespace().last() == Some("hook"))
                        {
                            assert_eq!(
                                u64::from_str_radix(row.split_whitespace().nth(1).unwrap(), 16)
                                    .unwrap(),
                                0,
                                "{symbols}"
                            );
                        }
                    }
                }
            }
        }
    }
}
