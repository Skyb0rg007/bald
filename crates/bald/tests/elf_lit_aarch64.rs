#![cfg(target_os = "linux")]

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_core::TestDir;
use bald_test_support_base::elf_tools::{clang_object, read_at_va, readelf_stdout, sym_addr};
use bald_test_support_lld::{Flavor, reference_lld_path};
use std::path::Path;
use std::process::{Command, Output};

fn link(linker: &Path, image: &Path, objects: &[&Path], flags: &[&str]) -> Output {
    Command::new(linker)
        .env("BALD_CACHE", "0")
        .args(flags)
        .args(objects)
        .arg("-o")
        .arg(image)
        .output()
        .unwrap()
}

fn success(out: Output) {
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

fn plt_address(image: &Path) -> Option<u64> {
    let sections = readelf_stdout(&["-SW"], image);
    sections.lines().find_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        let at = fields.iter().position(|s| *s == ".plt")?;
        Some(u64::from_str_radix(fields[at + 2], 16).unwrap() + 32)
    })
}

#[test]
fn plt32_words_use_local_and_loader_selected_function_addresses() {
    let t = TestDir::new();
    for (target, big) in [("aarch64-linux-gnu", false), ("aarch64_be-linux-gnu", true)] {
        for visibility in ["", ".hidden foo", ".protected foo"] {
            let object = clang_object(
                &t.path("word.s"),
                &format!(
                    ".text\n.globl foo\n.type foo,@function\n{visibility}\nfoo: ret\n.data\n.globl field\nfield:\n.reloc .,R_AARCH64_PLT32,foo+4\n.word 0\n"
                ),
                &[&format!("--target={target}")],
            );
            for mode in ["-static", "-pie", "-shared"] {
                for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
                    for threads in ["--threads=1", "--threads=4"] {
                        let image = t.path("image");
                        success(link(
                            &linker,
                            &image,
                            &[&object],
                            &[mode, threads, "--emit-relocs", "-e", "foo"],
                        ));
                        let place = sym_addr(&image, "field");
                        let bytes: [u8; 4] = read_at_va(&image, place, 4).try_into().unwrap();
                        let delta = if big {
                            i32::from_be_bytes(bytes)
                        } else {
                            i32::from_le_bytes(bytes)
                        };
                        let target = place.wrapping_add_signed(delta as i64 - 4);
                        assert_eq!(
                            target,
                            plt_address(&image).unwrap_or_else(|| sym_addr(&image, "foo")),
                            "{mode} {visibility} {linker:?}"
                        );
                        let relocations = readelf_stdout(&["-rW"], &image);
                        assert!(
                            relocations.lines().any(|row| row
                                .split_whitespace()
                                .nth(1)
                                .and_then(|info| u64::from_str_radix(info, 16).ok())
                                .is_some_and(|info| info as u32 == 314)),
                            "{relocations}"
                        );
                    }
                }
            }
        }
        let weak = clang_object(
            &t.path("weak.s"),
            ".text\n.globl _start\n_start: ret\n.weak foo\n.type foo,@function\n.data\n.globl field\nfield:\n.reloc .,R_AARCH64_PLT32,foo+7\n.word 0\n",
            &[&format!("--target={target}")],
        );
        for mode in ["-static", "-pie", "-shared"] {
            for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
                let image = t.path("weak");
                success(link(&linker, &image, &[&weak], &[mode]));
                let place = sym_addr(&image, "field");
                let bytes = read_at_va(&image, place, 4).try_into().unwrap();
                let delta = if big {
                    i32::from_be_bytes(bytes)
                } else {
                    i32::from_le_bytes(bytes)
                };
                assert_eq!(
                    place.wrapping_add_signed(delta as i64 - 7),
                    plt_address(&image).unwrap_or(place)
                );
            }
        }
    }
}

#[test]
fn low_page_fields_refuse_preemption_but_keep_local_pic_and_copy_bindings() {
    let t = TestDir::new();
    for instruction in [
        "add x0,x0,:lo12:dat",
        "ldrb w0,[x0,:lo12:dat]",
        "ldrh w0,[x0,:lo12:dat]",
        "ldr w0,[x0,:lo12:dat]",
        "ldr x0,[x0,:lo12:dat]",
        "ldr q0,[x0,:lo12:dat]",
    ] {
        for definition in [
            ".data\n.p2align 4\ndat: .space 16",
            ".hidden dat\n.data\n.p2align 4\ndat: .space 16",
            ".protected dat\n.data\n.p2align 4\ndat: .space 16",
            ".set dat,0x800",
        ] {
            let object = clang_object(
                &t.path("low.s"),
                &format!(
                    ".text\n.globl _start\n_start: {instruction}\nret\n.globl dat\n{definition}\n"
                ),
                &["--target=aarch64-linux-gnu"],
            );
            for mode in ["-shared", "-pie", "-static"] {
                let expected = mode != "-shared" || !definition.starts_with(".data");
                for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
                    let out = link(&linker, &t.path("image"), &[&object], &[mode]);
                    assert_eq!(
                        out.status.success(),
                        expected,
                        "{instruction} {definition} {mode} {linker:?}: {}",
                        String::from_utf8_lossy(&out.stderr)
                    );
                }
            }
        }
    }
}

#[test]
fn imported_plt32_words_keep_noncanonical_dynamic_symbol_values() {
    let t = TestDir::new();
    for target in ["aarch64-linux-gnu", "aarch64_be-linux-gnu"] {
        let provider = clang_object(
            &t.path("provider.s"),
            ".text\n.globl foo\n.type foo,@function\nfoo: ret\n",
            &[&format!("--target={target}")],
        );
        for binding in [".globl", ".weak"] {
            let consumer = clang_object(
                &t.path("consumer.s"),
                &format!(
                    ".text\n.globl _start\n_start: ret\n{binding} foo\n.type foo,@function\n.data\n.globl field\nfield:\n.reloc .,R_AARCH64_PLT32,foo\n.word 0\n"
                ),
                &[&format!("--target={target}")],
            );
            for linker in [bald_executable(), reference_lld_path(Flavor::LdLld)] {
                let library = t.path("provider.so");
                success(link(
                    &linker,
                    &library,
                    &[&provider],
                    &["-shared", "--soname=provider.so"],
                ));
                for mode in ["-no-pie", "-pie", "-shared"] {
                    let image = t.path("image");
                    success(link(&linker, &image, &[&consumer, &library], &[mode]));
                    let place = sym_addr(&image, "field");
                    let bytes = read_at_va(&image, place, 4).try_into().unwrap();
                    let delta = if target.contains("_be") {
                        i32::from_be_bytes(bytes)
                    } else {
                        i32::from_le_bytes(bytes)
                    };
                    assert_eq!(
                        place.wrapping_add_signed(delta as i64),
                        plt_address(&image).unwrap()
                    );
                    let symbols = readelf_stdout(&["--dyn-syms", "-W"], &image);
                    let row: Vec<_> = symbols
                        .lines()
                        .find(|row| row.split_whitespace().last() == Some("foo"))
                        .unwrap()
                        .split_whitespace()
                        .collect();
                    assert_eq!(row[6], "UND", "{symbols}");
                    assert_eq!(u64::from_str_radix(row[1], 16).unwrap(), 0, "{symbols}");
                }
            }
        }
    }
}
