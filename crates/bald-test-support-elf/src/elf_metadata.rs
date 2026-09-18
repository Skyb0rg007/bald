use std::path::Path;
use std::process::Command;

use crate::elf_tools::readelf;

/// The (address, size) of every PT_NOTE.
pub fn note_segments(exe: &Path) -> Vec<(u64, u64)> {
    let out = Command::new(readelf())
        .args(["-lW"])
        .arg(exe)
        .output()
        .unwrap();
    String::from_utf8_lossy(&out.stdout)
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
    let out = Command::new(readelf())
        .args(["-sW"])
        .arg(exe)
        .output()
        .unwrap();
    let mut names = Vec::new();
    let mut in_symtab = false;
    for line in String::from_utf8_lossy(&out.stdout).lines() {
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
    let out = Command::new(readelf())
        .args(["-SW"])
        .arg(exe)
        .output()
        .unwrap();
    let text = String::from_utf8_lossy(&out.stdout);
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
        .chunks_exact(8)
        .map(|c| u64::from_le_bytes(c.try_into().unwrap()))
        .collect()
}
