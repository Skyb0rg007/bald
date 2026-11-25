//! Helpers shared by this binary's modules.

use bald_pe_incr_provider_facts::codec::Owner;
use bald_pe_incr_state::state::name_key;
use bald_test_support_base::bald_executable;
use bald_test_support_pe::pe::P;
use bald_test_support_pe::pe::read_at_rva;
use bald_test_support_pe::pe::run;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

pub(crate) fn derived_store(dir: &Path) -> PathBuf {
    let mut pending = vec![dir.to_owned()];
    let mut found = Vec::new();
    while let Some(dir) = pending.pop() {
        for entry in std::fs::read_dir(dir).unwrap() {
            let path = entry.unwrap().path();
            if path.is_dir() {
                pending.push(path);
            } else if path.file_name().unwrap().to_string_lossy().ends_with(".pe-reuse")
                && !path.components().any(|part| part.as_os_str().to_string_lossy().starts_with("fresh-"))
            {
                found.push(path);
            }
        }
    }
    assert_eq!(found.len(), 1);
    found.pop().unwrap()
}

pub(crate) fn pdb_contributions(pdb: &std::path::Path, image: &std::path::Path) -> Vec<(u64, u64)> {
    let bytes = std::fs::read(pdb).unwrap();
    let reader = bald_pdb_msf::msf::Reader::new(&bytes).unwrap();
    let dbi = reader.stream(3).unwrap().unwrap();
    let word16 = |b: &[u8], at| u16::from_le_bytes(b[at..at + 2].try_into().unwrap());
    let word32 = |b: &[u8], at| u32::from_le_bytes(b[at..at + 4].try_into().unwrap());
    let image = std::fs::read(image).unwrap();
    let pe = word32(&image, 0x3c) as usize;
    let sections = pe + 24 + usize::from(word16(&image, pe + 20));
    let start = 64 + word32(&dbi, 24) as usize;
    let end = start + word32(&dbi, 28) as usize;
    dbi[start + 4..end]
        .as_chunks::<28>()
        .0
        .iter()
        .map(|row| {
            let number = word16(row, 0);
            let base = word32(&image, sections + (usize::from(number) - 1) * 40 + 12);
            (u64::from(base) + u64::from(word32(row, 4)), u64::from(word32(row, 8)))
        })
        .collect()
}

pub(crate) fn pdb_publics(
    pdb: &std::path::Path,
    image: &std::path::Path,
) -> std::collections::BTreeMap<String, (u64, u32)> {
    run(Command::new("llvm-pdbutil").args(["dump", "-summary", "-publics"]).arg(pdb));
    let bytes = std::fs::read(pdb).unwrap();
    let reader = bald_pdb_msf::msf::Reader::new(&bytes).unwrap();
    let info = reader.stream(1).unwrap().unwrap();
    let dbi = reader.stream(3).unwrap().unwrap();
    let word16 = |data: &[u8], at| u16::from_le_bytes(data[at..at + 2].try_into().unwrap());
    let word32 = |data: &[u8], at| u32::from_le_bytes(data[at..at + 4].try_into().unwrap());
    let publics = reader.stream(word16(&dbi, 16) as usize).unwrap().unwrap();
    let records = reader.stream(word16(&dbi, 20) as usize).unwrap().unwrap();
    let image_bytes = std::fs::read(image).unwrap();
    let pe = word32(&image_bytes, 0x3c) as usize;
    let optional = pe + 24;
    let pe32 = word16(&image_bytes, optional) == 0x10b;
    let sections = optional + usize::from(word16(&image_bytes, pe + 20));
    let section_count = word16(&image_bytes, pe + 6);
    let debug = optional + if pe32 { 96 } else { 112 } + 6 * 8;
    let directory =
        read_at_rva(image, u64::from(word32(&image_bytes, debug)), word32(&image_bytes, debug + 4) as usize);
    let codeview = directory.as_chunks::<28>().0.iter().find(|row| word32(*row, 12) == 2).unwrap();
    let rsds = word32(codeview, 24) as usize;
    assert_eq!(&image_bytes[rsds..rsds + 4], b"RSDS");
    assert_eq!(&image_bytes[rsds + 4..rsds + 20], &info[12..28], "image/PDB GUID mismatch");
    assert_eq!(&image_bytes[rsds + 20..rsds + 24], &info[8..12], "image/PDB age mismatch");
    let start = 28 + word32(&publics, 0) as usize;
    let map = &publics[start..start + word32(&publics, 4) as usize];
    let mut result = std::collections::BTreeMap::new();
    for entry in map.as_chunks::<4>().0 {
        let at = word32(entry, 0) as usize;
        let record = &records[at..at + 2 + usize::from(word16(&records, at))];
        assert_eq!(word16(record, 2), 0x110e);
        let section = word16(record, 12);
        assert!(section <= section_count);
        let base = if section == 0 { 0 } else { word32(&image_bytes, sections + (usize::from(section) - 1) * 40 + 12) };
        let name = &record[14..];
        let name = std::str::from_utf8(&name[..name.iter().position(|&b| b == 0).unwrap()]).unwrap().to_owned();
        assert!(result.insert(name, (u64::from(base) + u64::from(word32(record, 8)), word32(record, 4))).is_none());
    }
    result
}

pub(crate) fn corrupt_unneeded_owner(path: &Path, name: &[u8]) {
    let mut bytes = std::fs::read(path).unwrap();
    let word = |b: &[u8]| usize::try_from(u64::from_le_bytes(b.try_into().unwrap())).unwrap();
    let footer = bytes.len() - 32;
    assert_eq!(&bytes[footer..footer + 8], b"BRUSEDAT");
    let index_len = word(&bytes[footer + 8..footer + 16]);
    let start = footer - index_len;
    let owners: Vec<_> = bytes[start + 16..footer]
        .as_chunks::<48>()
        .0
        .iter()
        .filter_map(|entry| {
            let offset = word(&entry[16..24]);
            let size = word(&entry[24..32]);
            let row = Owner::decode(&bytes[offset..offset + size])?;
            row.bindings.iter().any(|b| b.key == name_key(name) && b.kind == 3 && b.value == 32).then_some(offset)
        })
        .collect();
    assert_eq!(owners.len(), 1);
    // Corrupt only this payload. The sealed index and the independently
    // authenticated per-name definer facts remain intact.
    bytes[owners[0] + 8] ^= 1;
    std::fs::write(path, bytes).unwrap();
}

/// Assemble `source` for x86-64 MinGW into `<dir>/<name>.obj`.
pub(crate) fn assemble(t: &P, name: &str, source: &str) {
    std::fs::write(t.path(&format!("{name}.s")), source).unwrap();
    run(Command::new("clang")
        .args(["-target", "x86_64-w64-windows-gnu", "-c"])
        .arg(t.path(&format!("{name}.s")))
        .arg("-o")
        .arg(t.path(&format!("{name}.obj"))));
}

/// An /INCREMENTAL link of `inputs` into `app.exe`, with its cache, and its log.
pub(crate) fn link_incremental(t: &P, inputs: &[&str]) -> String {
    let output = Command::new(bald_executable())
        .args([
            "--no-fork",
            "--stats",
            "/incremental",
            "/nodefaultlib",
            "/entry:entry",
            "/subsystem:console",
            "/opt:noref",
            "/safeseh:no",
            "/machine:x64",
        ])
        .arg(format!("/out:{}", t.path("app.exe").display()))
        .args(inputs.iter().map(|input| t.path(input)))
        .env("BALD_CACHE", t.path("app.cache"))
        .output()
        .unwrap();
    assert!(output.status.success(), "{}", String::from_utf8_lossy(&output.stderr));
    String::from_utf8(output.stderr).unwrap()
}
