//! Audit 34 (PEARM64): the COFF objects in lld-link `/implib` (and
//! `ld.lld -m arm64pe --out-implib`) import libraries, against LLVM's
//! import-library writer as LLD 23 uses it.

use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64};
use bald_pe_implib::lld_link_import_library;
use bald_pe_write_types::ExportSymbol;

fn symbol(name: &str) -> ExportSymbol {
    ExportSymbol {
        symbol: Some(name.to_owned().into()),
        name: name.to_owned().into(),
        ordinal: 1,
        explicit_ordinal: false,
        is_data: false,
        noname: false,
        private: false,
        is_constant: false,
        forwarder: None,
        renames: None,
    }
}

/// The archive's COFF object members (not linker members, the long-name
/// member or short import members).
fn objects(archive: &[u8]) -> Vec<&[u8]> {
    assert_eq!(&archive[..8], b"!<arch>\n");
    let mut at = 8;
    let mut found = Vec::new();
    while at + 60 <= archive.len() {
        let header = &archive[at..at + 60];
        let size: usize = std::str::from_utf8(&header[48..58]).unwrap().trim().parse().unwrap();
        let data = &archive[at + 60..at + 60 + size];
        let name = std::str::from_utf8(&header[..16]).unwrap().trim_end();
        if name != "/" && name != "//" && data[..4] != [0, 0, 0xff, 0xff] {
            found.push(data);
        }
        at += 60 + size + size % 2;
    }
    found
}

fn u16_at(data: &[u8], at: usize) -> u16 {
    u16::from_le_bytes([data[at], data[at + 1]])
}

fn u32_at(data: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(data[at..at + 4].try_into().unwrap())
}

/// `(name, section number, storage class)` of each symbol record.
fn symbols(object: &[u8]) -> Vec<(String, i16, u8)> {
    let table = u32_at(object, 8) as usize;
    let count = u32_at(object, 12) as usize;
    let strings = table + 18 * count;
    let mut out = Vec::new();
    let mut index = 0;
    while index < count {
        let record = &object[table + 18 * index..table + 18 * index + 18];
        let name = if record[..4] == [0; 4] {
            let start = strings + u32_at(record, 4) as usize;
            let end = start + object[start..].iter().position(|&b| b == 0).unwrap();
            String::from_utf8_lossy(&object[start..end]).into_owned()
        } else {
            String::from_utf8_lossy(&record[..8]).trim_end_matches('\0').to_owned()
        };
        out.push((name, u16_at(record, 12) as i16, record[16]));
        index += 1 + record[17] as usize;
    }
    out
}

/// Severity: wrong-output (import-library bytes).
/// Reference: LLVM's `ObjectFactory` (lld-link 23 `/implib`, `ld.lld -m
/// arm64pe --out-implib`, llvm-lib, llvm-dlltool) writes each import
/// descriptor, null descriptor and null thunk object with COFF header
/// Characteristics 0 for 64-bit machines (`IMAGE_FILE_32BIT_MACHINE`
/// only for 32-bit ones). Repro: `lld-link /dll /noentry en.obj
/// /export:exp1 /implib:x.lib` (ARM64 or x64): LLD 23's three object
/// members have Characteristics 0x0; bald's 0x20
/// (`IMAGE_FILE_LARGE_ADDRESS_AWARE`).
/// Offender: crates/bald-pe-implib/src/descriptor.rs `object`.
#[test]
fn a34_pearm64_10_import_library_objects_have_no_characteristics() {
    for machine in [IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_AMD64] {
        let archive = lld_link_import_library(machine, b"x.dll", &[symbol("exp1")], false).unwrap();
        let members = objects(&archive);
        assert_eq!(members.len(), 3);
        let flags: Vec<u16> = members.iter().map(|object| u16_at(object, 18)).collect();
        assert_eq!(flags, [0, 0, 0], "machine {machine:#x}");
    }
}

/// Severity: wrong-output (import-library bytes).
/// Reference: LLVM's `createImportDescriptor` writes two sections,
/// `.idata$2` (the descriptor, three ADDR32NB relocations) and `.idata$6`
/// (the DLL name), and names `.idata$4`/`.idata$5` with undefined
/// (section 0) `IMAGE_SYM_CLASS_SECTION` (0x68) symbols, which the
/// linker binds to the import's grouped `.idata$4`/`.idata$5` chunks.
/// Repro: as A34-PEARM64-10: LLD 23's `__IMPORT_DESCRIPTOR_x` member has
/// 2 sections (352 bytes); bald's has 4 (empty 8-aligned `.idata$4` and
/// `.idata$5` sections, symbols STATIC in them; 432 bytes).
/// Offender: crates/bald-pe-implib/src/descriptor.rs `members` (`anchor`).
#[test]
fn a34_pearm64_11_import_descriptor_names_idata4_and_idata5_by_section_symbols() {
    let archive = lld_link_import_library(IMAGE_FILE_MACHINE_ARM64, b"x.dll", &[symbol("exp1")], false).unwrap();
    let descriptor = objects(&archive)[0];
    assert_eq!(u16_at(descriptor, 2), 2, "LLVM writes only .idata$2 and .idata$6");
    let symbols = symbols(descriptor);
    for name in [".idata$4", ".idata$5"] {
        let symbol = symbols.iter().find(|(n, _, _)| n == name).unwrap_or_else(|| panic!("{name}: {symbols:?}"));
        assert_eq!((symbol.1, symbol.2), (0, 0x68), "{name}");
    }
}
