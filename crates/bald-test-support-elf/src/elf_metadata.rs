use std::path::Path;

use crate::elf_tools::readelf_stdout;

/// The (address, size) of every PT_NOTE.
pub fn note_segments(exe: &Path) -> Vec<(u64, u64)> {
    readelf_stdout(&["-lW"], exe)
        .lines()
        .filter_map(|line| {
            let f: Vec<&str> = line.split_whitespace().collect();
            (f.first() == Some(&"NOTE")).then(|| {
                (
                    u64::from_str_radix(f[2].trim_start_matches("0x"), 16).unwrap(),
                    u64::from_str_radix(f[4].trim_start_matches("0x"), 16).unwrap(),
                )
            })
        })
        .collect()
}

/// The names in `.symtab` (not `.dynsym`), section symbols excluded.
pub fn static_symbol_names(exe: &Path) -> Vec<String> {
    let mut names = Vec::new();
    let mut in_symtab = false;
    for line in readelf_stdout(&["-sW"], exe).lines() {
        if line.contains("Symbol table '.symtab'") {
            in_symtab = true;
            continue;
        }
        if line.contains("Symbol table '.dynsym'") {
            in_symtab = false;
            continue;
        }
        let f: Vec<&str> = line.split_whitespace().collect();
        if in_symtab && f.len() >= 8 && f[3] != "SECTION" && f[3] != "FILE" && f[3] != "Type" {
            names.push(f[7].to_string());
        }
    }
    names
}

/// The zlib CRC-32 `.gnu_debuglink` carries, recomputed here so the test
/// checks the linker's value rather than repeating its code.
pub fn crc32(data: &[u8]) -> u32 {
    let mut crc = !0u32;
    for &b in data {
        crc ^= b as u32;
        for _ in 0..8 {
            crc = (crc >> 1) ^ (0xEDB8_8320 & (!(crc & 1)).wrapping_add(1));
        }
    }
    !crc
}

/// The addresses in `__patchable_function_entries`, in file order.
pub fn link_order_table(exe: &Path) -> Vec<u64> {
    let text = readelf_stdout(&["-SW"], exe);
    let row = text
        .lines()
        .find(|l| l.contains("__patchable_function_entries"))
        .expect("no __patchable_function_entries");
    // [nr] name type addr off size ... — with the brackets split off, the
    // offset and size are fields 4 and 5.
    let cleaned = row.replace(['[', ']'], " ");
    let f: Vec<&str> = cleaned.split_whitespace().collect();
    let (off, size) = (
        usize::from_str_radix(f[4], 16).unwrap(),
        usize::from_str_radix(f[5], 16).unwrap(),
    );
    let data = std::fs::read(exe).unwrap();
    data[off..off + size]
        .as_chunks::<8>()
        .0
        .iter()
        .map(|c| u64::from_le_bytes(*c))
        .collect()
}

pub fn dynamic_symbols(text: &str, normalize: impl Fn(&str) -> String) -> Vec<String> {
    let mut symbols: Vec<_> = text
        .lines()
        .filter_map(|line| {
            let words: Vec<_> = line.split_whitespace().collect();
            (words.len() >= 8 && words[0].ends_with(':') && words[4] != "LOCAL")
                .then(|| format!("{} {} {}", words[3], words[4], normalize(words[7])))
        })
        .collect();
    symbols.sort();
    symbols
}

pub fn assert_dso_exports(image: &Path, soname: &str, exports: &[&str]) {
    let text = readelf_stdout(&["-hd", "-W"], image);
    assert!(text.contains("DYN"), "not ET_DYN:\n{text}");
    assert!(text.contains(soname), "no SONAME:\n{text}");
    let output = std::process::Command::new("llvm-nm")
        .arg("-D")
        .arg(image)
        .output()
        .unwrap();
    let symbols = String::from_utf8_lossy(&output.stdout);
    for symbol in exports {
        assert!(symbols.contains(symbol), "exports missing:\n{symbols}");
    }
}

pub fn section_address(image: &Path, name: &str) -> u64 {
    readelf_stdout(&["-SW"], image)
        .lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            let index = fields.iter().position(|field| *field == name)?;
            Some(u64::from_str_radix(fields[index + 2], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("missing section {name}"))
}

pub fn comparable_program_headers(text: &str) -> impl Iterator<Item = Vec<&str>> {
    text.lines().filter_map(|line| {
        let fields: Vec<_> = line.split_whitespace().collect();
        (line.starts_with("  ")
            && fields.len() >= 8
            && fields[1].starts_with("0x")
            && fields[0] != "LOAD"
            && !fields[0].starts_with("RISCV")
            && fields[0] != "ATTRIBUTES")
            .then_some(fields)
    })
}

/// Stable dynamic-symbol metadata, excluding addresses and ordinal indices.
pub fn dynamic_symbol_shape(text: &str) -> Vec<String> {
    text.lines()
        .skip(3)
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            (f.len() >= 8).then(|| format!("sym {} {} {} {}", f[3], f[4], f[5], f[7]))
        })
        .collect()
}

/// Relocation kind and referenced symbol, with address-only RELATIVE entries normalized.
pub fn relocation_symbol_shape(text: &str, prefix: &str) -> Vec<String> {
    text.lines()
        .filter_map(|line| {
            let f: Vec<_> = line.split_whitespace().collect();
            if f.len() < 3 || !f[2].starts_with(prefix) {
                return None;
            }
            let symbol = if f.len() >= 5 && !f[2].ends_with("RELATIVE") {
                f[4]
            } else {
                ""
            };
            Some(format!("rel {} {symbol}", f[2]))
        })
        .collect()
}

pub fn dynamic_symbol_address(text: &str, name: &str) -> u64 {
    text.lines()
        .find_map(|line| {
            let fields: Vec<_> = line.split_whitespace().collect();
            (fields.len() >= 8 && fields[7] == name)
                .then(|| u64::from_str_radix(fields[1], 16).unwrap())
        })
        .unwrap_or_else(|| panic!("missing dynamic symbol {name}"))
}
