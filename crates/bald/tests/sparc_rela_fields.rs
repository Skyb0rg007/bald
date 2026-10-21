//! RELA immediates replace their old bits and preserve the rest of the word.

use bald_test_support_base::bald_executable;
use bald_test_support_base::elf_tools::{available, read_at_va, readelf, readelf_stdout, sym_addr};
use std::path::{Path, PathBuf};
use std::process::{Command, Output};

struct Fixture(tempfile::TempDir);

impl Fixture {
    fn new() -> Option<Self> {
        if !available("clang") || !available(readelf()) {
            eprintln!("skip: clang or readelf unavailable");
            return None;
        }
        let t = Self(tempfile::tempdir().unwrap());
        if !t.compile("probe", ".text\nnop\n", &[]).status.success() {
            eprintln!("skip: clang SPARC64 assembler unavailable");
            return None;
        }
        Some(t)
    }

    fn path(&self, name: &str) -> PathBuf {
        self.0.path().join(name)
    }

    fn compile(&self, name: &str, source: &str, flags: &[&str]) -> Output {
        let extension = if flags.is_empty() { "s" } else { "c" };
        let src = self.path(&format!("{name}.{extension}"));
        std::fs::write(&src, source).unwrap();
        Command::new("clang")
            .args(["--target=sparc64-linux-gnu", "-c"])
            .args(flags)
            .arg(src)
            .arg("-o")
            .arg(self.path(&format!("{name}.o")))
            .output()
            .unwrap()
    }

    fn assembly(&self, name: &str, source: &str) -> PathBuf {
        let out = self.compile(name, source, &[]);
        assert!(out.status.success(), "{out:?}");
        self.path(&format!("{name}.o"))
    }

    fn link(&self, name: &str, inputs: &[&Path], flags: &[&str]) {
        let out = Command::new(bald_executable())
            .args(["--no-fork", "--threads=1"])
            .env("BALD_CACHE", "0")
            .args(flags)
            .args(inputs)
            .arg("-o")
            .arg(self.path(name))
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    fn word(&self, image: &str, symbol: &str) -> u32 {
        let image = self.path(image);
        u32::from_be_bytes(
            read_at_va(&image, sym_addr(&image, symbol), 4)
                .try_into()
                .unwrap(),
        )
    }

    fn function(&self, image: &str) -> Vec<u8> {
        let image = self.path(image);
        let table = readelf_stdout(&["-sW"], &image);
        let row = table
            .lines()
            .find(|row| row.split_whitespace().last() == Some("get"))
            .unwrap();
        let size = row.split_whitespace().nth(2).unwrap().parse().unwrap();
        read_at_va(&image, sym_addr(&image, "get"), size)
    }
}

#[test]
fn absolute_fragments_clear_their_fields_and_preserve_adjacent_bits() {
    let Some(t) = Fixture::new() else { return };
    for (reloc, mask, value, encoded) in [
        ("R_SPARC_5", 31, 2i64, 2),
        ("R_SPARC_6", 63, 2, 2),
        ("R_SPARC_7", 127, 2, 2),
        ("R_SPARC_10", 1023, 2, 2),
        ("R_SPARC_11", 2047, 2, 2),
        ("R_SPARC_13", 8191, 2, 2),
        ("R_SPARC_22", 4194303, 2, 2),
        ("R_SPARC_HI22", 4194303, 0x12345678, 0x12345678 >> 10),
        (
            "R_SPARC_LM22",
            4194303,
            0x123456789abcdef0,
            0x9abcdef0 >> 10,
        ),
        ("R_SPARC_LO10", 1023, 42, 42),
        ("R_SPARC_HIPLT22", 4194303, 0x12345678, 0x12345678 >> 10),
        ("R_SPARC_LOPLT10", 1023, 42, 42),
        ("R_SPARC_OLO10", 8191, 42, 42),
        (
            "R_SPARC_HH22",
            4194303,
            0x123456789abcdef0,
            0x123456789abcdef0u64 >> 42,
        ),
        ("R_SPARC_HM10", 1023, 0x123456789abcdef0, 0x278),
        ("R_SPARC_HIX22", 4194303, -8, 0),
        ("R_SPARC_LOX10", 8191, -8, 0x1ff8),
        (
            "R_SPARC_H44",
            4194303,
            0xa123456789a,
            0xa123456789au64 >> 22,
        ),
        ("R_SPARC_M44", 1023, 0xa123456789a, 0x167),
        ("R_SPARC_L44", 4095, 0xa123456789a, 0x89a),
    ] {
        let opcode = if mask == 0x3f_ffff {
            0x0300_0000u32
        } else {
            0x9010_2000
        };
        for original in [opcode | mask, opcode | (mask >> 1)] {
            let input = t.assembly(
                "input",
                &format!(
                    ".text\n.globl _start\n_start:\n.reloc .,{reloc},value+5\n.word {original}\n"
                ),
            );
            let provider = t.assembly(
                "provider",
                &format!(".globl value\n.set value,{}\n", value - 5),
            );
            for partial in [false, true] {
                let inputs = if partial {
                    t.link("partial.o", &[&input, &provider], &["-r"]);
                    vec![t.path("partial.o")]
                } else {
                    vec![input.clone(), provider.clone()]
                };
                t.link(
                    "exe",
                    &inputs.iter().map(PathBuf::as_path).collect::<Vec<_>>(),
                    &[],
                );
                assert_eq!(
                    t.word("exe", "_start"),
                    (original & !mask) | encoded as u32,
                    "{reloc} partial={partial}"
                );
            }
        }
    }
}

#[test]
fn displacements_replace_the_entire_split_field() {
    let Some(t) = Fixture::new() else { return };
    for (reloc, mask, encoded) in [
        ("R_SPARC_PC10", 1023, 4),
        ("R_SPARC_PC22", 4194303, 0),
        ("R_SPARC_PC_LM22", 4194303, 0),
        ("R_SPARC_PC_HH22", 4194303, 0),
        ("R_SPARC_PC_HM10", 1023, 0),
        ("R_SPARC_PCPLT10", 1023, 4),
        ("R_SPARC_PCPLT22", 4194303, 0),
        ("R_SPARC_WDISP16", 0x303fff, 1),
        ("R_SPARC_WDISP19", 0x7ffff, 1),
        ("R_SPARC_WDISP22", 0x3fffff, 1),
        ("R_SPARC_WDISP30", 0x3fffffff, 1),
        ("R_SPARC_WPLT30", 0x3fffffff, 1),
    ] {
        let opcode = match reloc {
            "R_SPARC_WDISP16" => 0x02c8_4000,
            "R_SPARC_WDISP19" => 0x0240_0000,
            "R_SPARC_WDISP22" => 0x0280_0000,
            "R_SPARC_WDISP30" | "R_SPARC_WPLT30" => 0x4000_0000,
            _ if mask == 0x3f_ffff => 0x0300_0000,
            _ => 0x9000_2000,
        };
        let original = opcode | mask;
        let input = t.assembly("input", &format!(
            ".text\n.globl _start\n_start:\n.reloc .,{reloc},dest\n.word {original}\n.globl dest\n.type dest,@function\ndest:nop\n"));
        t.link("exe", &[&input], &[]);
        assert_eq!(
            t.word("exe", "_start"),
            (original & !mask) | encoded,
            "{reloc}"
        );
    }
}

fn dirty_fields(object: &Path) -> usize {
    let mut bytes = std::fs::read(object).unwrap();
    assert_eq!(&bytes[4..6], &[2, 2]);
    let u32_at = |o| u32::from_be_bytes(bytes[o..o + 4].try_into().unwrap());
    let u64_at = |o| u64::from_be_bytes(bytes[o..o + 8].try_into().unwrap()) as usize;
    let headers = u64_at(40);
    let count = u16::from_be_bytes(bytes[60..62].try_into().unwrap()) as usize;
    let mut fields = Vec::new();
    for index in 0..count {
        let header = headers + index * 64;
        if u32_at(header + 4) != 4 {
            continue;
        }
        let target = headers + u32_at(header + 44) as usize * 64;
        let start = u64_at(target + 24);
        let relocations = u64_at(header + 24);
        for offset in (relocations..relocations + u64_at(header + 32)).step_by(24) {
            let kind = u32_at(offset + 12) & 255;
            let mask = match kind {
                9 | 15 | 56 | 60 | 64 | 67 | 72 => 0x3f_ffffu32,
                12 | 13 | 57 | 61 | 68 => 0x3ff,
                14 | 65 | 73 => 0x1fff,
                59 | 63 => 0x3fff_ffff,
                _ => continue,
            };
            fields.push((start + u64_at(offset), mask));
        }
    }
    for &(offset, mask) in &fields {
        let word = u32::from_be_bytes(bytes[offset..offset + 4].try_into().unwrap());
        bytes[offset..offset + 4].copy_from_slice(&(word | mask).to_be_bytes());
    }
    std::fs::write(object, bytes).unwrap();
    fields.len()
}

#[test]
fn got_and_tls_sequences_ignore_stale_immediates() {
    let Some(t) = Fixture::new() else { return };
    let provider = t.assembly("provider", ".section .tdata,\"awT\",@progbits\n.space 64\n.globl value\n.type value,@tls_object\nvalue:.word 42\n");
    let helpers = t.assembly(
        "helpers",
        ".text\n.globl __tls_get_addr\n.type __tls_get_addr,@function\n__tls_get_addr:retl\nnop\n",
    );
    for model in [
        "local-exec",
        "initial-exec",
        "local-dynamic",
        "global-dynamic",
    ] {
        let out = t.compile(
            "getter",
            "extern __thread int value;\nint get(void) { return value; }\n",
            &["-fPIC", "-O1", &format!("-ftls-model={model}")],
        );
        assert!(out.status.success(), "{out:?}");
        let clean = t.path("getter.o");
        let dirty = t.path("dirty.o");
        std::fs::copy(&clean, &dirty).unwrap();
        assert!(dirty_fields(&dirty) >= 2, "{model}");
        for flags in [&[][..], &["-pie"], &["-shared"]] {
            if model == "local-exec" && flags.contains(&"-shared") {
                continue;
            }
            t.link("clean", &[&clean, &provider, &helpers], flags);
            t.link("dirty", &[&dirty, &provider, &helpers], flags);
            assert_eq!(
                t.function("clean"),
                t.function("dirty"),
                "{model} {flags:?}"
            );
        }
    }
    for reloc in ["R_SPARC_GOT10", "R_SPARC_GOT13", "R_SPARC_GOT22"] {
        let provider = t.assembly("data", ".data\n.globl data\ndata:.word 42\n");
        let clean = t.assembly(
            "input",
            &format!(".text\n.globl _start\n_start:\n.reloc .,{reloc},data\n.word 0x90002000\n"),
        );
        let dirty = t.path("dirty.o");
        std::fs::copy(&clean, &dirty).unwrap();
        assert_eq!(dirty_fields(&dirty), 1);
        t.link("clean", &[&clean, &provider], &[]);
        t.link("dirty", &[&dirty, &provider], &[]);
        assert_eq!(
            t.word("clean", "_start"),
            t.word("dirty", "_start"),
            "{reloc}"
        );
    }
}

/// `%hi` and its PLT form name a 32-bit address, and `%gdop`-less
/// `%hix`/`%lox` reach 2^32 either side of the GOT: past those the link
/// fails as lld's does, while `%lm` (the middle of a 64-bit address) does not.
#[test]
fn hi22_and_gotdata_out_of_range_are_refused() {
    let Some(t) = Fixture::new() else { return };
    for (reloc, opcode, refused) in [
        ("R_SPARC_HI22", 0x0300_0000u32, true),
        ("R_SPARC_HIPLT22", 0x0300_0000, true),
        ("R_SPARC_LM22", 0x0300_0000, false),
        ("R_SPARC_GOTDATA_HIX22", 0x0300_0000, true),
        ("R_SPARC_GOTDATA_LOX10", 0x9018_6000, true),
    ] {
        for (value, far) in [("0x12345678", false), ("0x500000000", true)] {
            let input = t.assembly(
                "input",
                &format!(".text\n.globl _start\n_start:\n.reloc .,{reloc},value\n.word {opcode}\n"),
            );
            let provider = t.assembly("provider", &format!(".globl value\n.set value,{value}\n"));
            let out = Command::new(bald_executable())
                .args(["--no-fork", "--threads=1", "-static"])
                .env("BALD_CACHE", "0")
                .arg(&input)
                .arg(&provider)
                .arg("-o")
                .arg(t.path("exe"))
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&out.stderr);
            if far && refused {
                assert!(
                    !out.status.success()
                        && stderr.contains(reloc)
                        && stderr.contains("out of range"),
                    "{reloc} at {value}: {stderr}"
                );
            } else {
                assert!(out.status.success(), "{reloc} at {value}: {stderr}");
            }
        }
    }
}
