//! GNU ld's direct linking to a DLL (`pe_implied_import_dll`): a MinGW link
//! may name a DLL where it would name its import library. ld reads the
//! DLL's export table and imports from it as from an import library; bald
//! writes that import library, so the DLL links exactly like one.

use anyhow::{Context, Result, bail};
use bald_pe_write_types::ExportSymbol;
use bstr::{BStr, BString, ByteSlice};

mod rva;

const IMAGE_FILE_DLL: u16 = 0x2000;

/// A DLL's import library, as GNU ld would import from the DLL.
pub struct DllImports {
    /// The DLL's own name, from its export directory: what the image will
    /// import from, whatever the file is called.
    pub name: BString,
    pub archive: Vec<u8>,
    /// The names it exports, in name-table order.
    pub exports: Vec<BString>,
}

fn u16_at(data: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(
        data.get(at..at.checked_add(2)?)?.try_into().ok()?,
    ))
}

fn u32_at(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}

/// Where a PE image's COFF file header is: past `MZ` and at `e_lfanew`,
/// after the `PE\0\0` signature.
fn file_header(data: &[u8]) -> Option<usize> {
    if !data.starts_with(b"MZ") {
        return None;
    }
    let at = usize::try_from(u32_at(data, 0x3c)?).ok()?;
    (data.get(at..at.checked_add(4)?)? == b"PE\0\0").then_some(at + 4)
}

/// Whether `data` is a PE image flagged as a DLL, as BFD's
/// `pe_bfd_is_dll` asks.
pub fn is_dll(data: &[u8]) -> bool {
    file_header(data)
        .and_then(|header| u16_at(data, header + 18))
        .is_some_and(|flags| flags & IMAGE_FILE_DLL != 0)
}

/// The import library GNU ld would make of the DLL in `data`, or `None` when
/// the DLL exports nothing (ld then has nothing to import from it).
///
/// As ld does, this imports every named export by name, with its index in
/// the name table as the hint. Exports only an ordinal names are not
/// importable. An export is DATA when the address selected by its
/// ordinal-table index lies in a non-executable section. Forwarders retain
/// code-import thunks: their RVA names a string rather than local data.
pub fn import_library(data: &[u8]) -> Result<Option<DllImports>> {
    const MALFORMED: &str = "malformed PE image";
    let header = file_header(data).context(MALFORMED)?;
    let machine = u16_at(data, header).context(MALFORMED)?;
    let sections = usize::from(u16_at(data, header + 2).context(MALFORMED)?);
    let optional = header + 20;
    let optional_size = usize::from(u16_at(data, header + 16).context(MALFORMED)?);
    let section_table = optional + optional_size;
    let optional_data = data.get(optional..section_table).context(MALFORMED)?;
    let directories = match u16_at(optional_data, 0).context(MALFORMED)? {
        0x10b => 92,
        0x20b => 108,
        magic => bail!("unknown PE optional-header magic {magic:#06x}"),
    };
    let directory_count = u32_at(optional_data, directories).context(MALFORMED)? as usize;
    let directory_end = directory_count
        .checked_mul(8)
        .and_then(|size| (directories + 4).checked_add(size))
        .context(MALFORMED)?;
    if directory_end > optional_data.len() {
        bail!("PE data directories exceed the optional header");
    }
    let section_headers = data
        .get(section_table..section_table + sections * 40)
        .context(MALFORMED)?
        .as_chunks::<40>()
        .0;
    if directory_count == 0 {
        return Ok(None);
    }
    let directories = optional + directories;
    let export_rva = u32_at(data, directories + 4).context(MALFORMED)?;
    let export_size = u32_at(data, directories + 8).context(MALFORMED)?;
    if export_size == 0 {
        return Ok(None);
    }
    let export_end = export_rva
        .checked_add(export_size)
        .context("PE export address range overflows")?;
    // Section names are arbitrary; use loader-visible permissions rather
    // than a fixed list of conventional data-section names.
    let mut data_ranges = Vec::new();
    let mut primary = None;
    for header in section_headers {
        let size = u32_at(header, 8).context(MALFORMED)?;
        let address = u32_at(header, 12).context(MALFORMED)?;
        let raw_size = u32_at(header, 16).context(MALFORMED)?;
        let size = size.max(raw_size);
        let range = (
            address,
            address
                .checked_add(size)
                .context("PE section address range overflows")?,
        );
        if size != 0 && u32_at(header, 36).context(MALFORMED)? & 0x2000_0000 == 0 {
            data_ranges.push(range);
        }
        if primary.is_none() && address <= export_rva && export_rva - address < size {
            primary = Some(
                rva::section(data, header).context("PE export section lies outside file bytes")?,
            );
        }
    }
    data_ranges.sort_unstable_by_key(|&(start, _)| start);
    let header_size = u32_at(optional_data, 60).context(MALFORMED)?;
    let mut reader = rva::Reader {
        primary: primary.unwrap_or(rva::Mapping {
            rva: 0,
            bytes: &data[..data.len().min(header_size as usize)],
        }),
        data,
        sections: section_headers,
        header_size,
    };
    let table = reader
        .bytes(export_rva)
        .and_then(|bytes| bytes.get(..40))
        .context("the PE export directory runs past mapped file bytes")?;
    // Header directories commonly point to a single section holding all
    // tables. Cache that section once before the per-export reads.
    reader.cache_section(u32_at(table, 32).context(MALFORMED)?);
    // Directory members are RVAs, independently mapped through the image.
    // Its advertised range identifies forwarder strings, not a bound on tables.
    let word = |rva: u32| reader.bytes(rva).and_then(|bytes| u32_at(bytes, 0));
    let string = |rva: u32| -> Result<&BStr> {
        let bytes = reader.bytes(rva).context(MALFORMED)?;
        let end = match bytes {
            [0, ..] => Some(0),
            [_, 0, ..] => Some(1),
            _ => bald_byte_search::find(0, bytes),
        }
        .context(MALFORMED)?;
        Ok(bytes[..end].as_bstr())
    };
    let name = string(u32_at(table, 12).context(MALFORMED)?)
        .context("cannot read the DLL name in its export directory")?;
    let count = u32_at(table, 24).context(MALFORMED)?;
    let function_count = u32_at(table, 20).context(MALFORMED)?;
    let functions = u32_at(table, 28).context(MALFORMED)?;
    let names = u32_at(table, 32).context(MALFORMED)?;
    let ordinals = u32_at(table, 36).context(MALFORMED)?;
    let mut exports = Vec::with_capacity(count.min(65536) as usize);
    for i in 0..count {
        let entry = |table: u32| {
            i.checked_mul(4)
                .and_then(|index| table.checked_add(index))
                .and_then(word)
        };
        let export =
            string(entry(names).context(MALFORMED)?).context("cannot read a PE export name")?;
        if export.is_empty() {
            continue;
        }
        let ordinal = i
            .checked_mul(2)
            .and_then(|index| ordinals.checked_add(index))
            .and_then(|rva| reader.bytes(rva))
            .and_then(|bytes| u16_at(bytes, 0))
            .context("cannot read a PE export ordinal")?;
        if u32::from(ordinal) >= function_count {
            bail!("PE export ordinal exceeds the address table");
        }
        let function = functions
            .checked_add(u32::from(ordinal) * 4)
            .and_then(word)
            .context("cannot read a PE export address")?;
        let forwarder = (export_rva..export_end).contains(&function);
        let data_section = data_ranges
            .partition_point(|&(start, _)| start <= function)
            .checked_sub(1)
            .is_some_and(|index| function < data_ranges[index].1);
        exports.push(ExportSymbol {
            name: export.to_owned(),
            symbol: None,
            // The hint, which ld keeps to 16 bits.
            ordinal: i as u16,
            explicit_ordinal: false,
            is_data: !forwarder && data_section,
            noname: false,
            private: false,
            is_constant: false,
            forwarder: None,
            renames: None,
        });
    }
    let archive = bald_pe_implib::dll_import_library(machine, name, &exports)?;
    Ok(Some(DllImports {
        name: name.to_owned(),
        archive,
        exports: exports.into_iter().map(|export| export.name).collect(),
    }))
}

/// The import libraries GNU ld makes of a `.def` file's `IMPORTS`
/// (`pe_process_import_defs`): per DLL, in order of first mention, the
/// DLL's name and an archive whose members import each entry by name or
/// ordinal under its internal name (i386's with the leading `_`, but for a
/// fastcall `@name`).
pub fn definition_imports(
    machine: u16,
    imports: &[bald_pe_definition_types::DefImport],
) -> Result<Vec<(BString, Vec<u8>)>> {
    let mut modules: Vec<(BString, Vec<ExportSymbol>)> = Vec::new();
    for import in imports {
        let symbol = import.symbol().to_owned();
        let imported = import.its_name.as_deref().or(import.name.as_deref());
        let renames = (import.ordinal.is_none() && imported != Some(&*symbol)).then(|| {
            Box::new(bald_pe_write_types::ExportRenames {
                export_as: imported.map(|s| BString::from(s.as_slice())),
                ..Default::default()
            })
        });
        let export = ExportSymbol {
            name: symbol,
            symbol: None,
            ordinal: import.ordinal.unwrap_or(0),
            explicit_ordinal: import.ordinal.is_some(),
            is_data: false,
            noname: import.ordinal.is_some(),
            private: false,
            is_constant: false,
            forwarder: None,
            renames,
        };
        match modules
            .iter_mut()
            .find(|(name, _)| name.eq_ignore_ascii_case(&import.module))
        {
            Some((_, exports)) => exports.push(export),
            None => modules.push((import.module.clone(), vec![export])),
        }
    }
    modules
        .into_iter()
        .map(|(name, exports)| {
            let archive = bald_pe_implib::import_library(machine, &name, &exports)?;
            Ok((name, archive))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::{import_library, is_dll};

    /// A PE32+ DLL `t.dll` with `.text` at 0x1000, `.data` at 0x2000 and
    /// `.edata` at 0x3000 exporting `names` with the given function RVAs.
    fn dll(names: &[&str], functions: &[u32]) -> Vec<u8> {
        let mut image = vec![0; 0x400];
        image[..2].copy_from_slice(b"MZ");
        image[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        image[0x40..0x44].copy_from_slice(b"PE\0\0");
        let header = 0x44;
        image[header..header + 2].copy_from_slice(&0x8664u16.to_le_bytes());
        image[header + 2..header + 4].copy_from_slice(&3u16.to_le_bytes());
        image[header + 16..header + 18].copy_from_slice(&240u16.to_le_bytes());
        image[header + 18..header + 20].copy_from_slice(&0x2022u16.to_le_bytes());
        let optional = header + 20;
        image[optional..optional + 2].copy_from_slice(&0x20bu16.to_le_bytes());
        image[optional + 60..optional + 64].copy_from_slice(&0x200u32.to_le_bytes());
        image[optional + 108..optional + 112].copy_from_slice(&16u32.to_le_bytes());
        image[optional + 112..optional + 116].copy_from_slice(&0x3000u32.to_le_bytes());
        image[optional + 116..optional + 120].copy_from_slice(&0x200u32.to_le_bytes());
        let table = optional + 240;
        for (i, (name, address)) in [(".text", 0x1000u32), (".data", 0x2000), (".edata", 0x3000)]
            .iter()
            .enumerate()
        {
            let at = table + 40 * i;
            image[at..at + name.len()].copy_from_slice(name.as_bytes());
            image[at + 8..at + 12].copy_from_slice(&0x200u32.to_le_bytes());
            image[at + 12..at + 16].copy_from_slice(&address.to_le_bytes());
            image[at + 16..at + 20].copy_from_slice(&0x200u32.to_le_bytes());
            image[at + 20..at + 24].copy_from_slice(&0x200u32.to_le_bytes());
            let flags = if i == 0 { 0x6000_0020u32 } else { 0xc000_0040 };
            image[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        }
        // The export directory, read from file offset 0x200.
        let mut edata = vec![0u8; 40];
        let put = |edata: &mut Vec<u8>, at: usize, value: u32| {
            edata[at..at + 4].copy_from_slice(&value.to_le_bytes());
        };
        let rva = |edata: &Vec<u8>| 0x3000 + edata.len() as u32;
        put(&mut edata, 20, functions.len() as u32);
        put(&mut edata, 24, names.len() as u32);
        let at = rva(&edata);
        put(&mut edata, 28, at);
        for &function in functions {
            edata.extend_from_slice(&function.to_le_bytes());
        }
        let name_table = edata.len();
        let at = rva(&edata);
        put(&mut edata, 32, at);
        edata.resize(edata.len() + 4 * names.len(), 0);
        for (i, name) in names.iter().enumerate() {
            let at = rva(&edata);
            put(&mut edata, name_table + 4 * i, at);
            edata.extend_from_slice(name.as_bytes());
            edata.push(0);
        }
        let at = rva(&edata);
        put(&mut edata, 36, at);
        for i in 0..names.len() {
            edata.extend_from_slice(&(i as u16).to_le_bytes());
        }
        let at = rva(&edata);
        put(&mut edata, 12, at);
        edata.extend_from_slice(b"t.dll\0");
        image.truncate(0x200);
        image.extend_from_slice(&edata);
        image.resize(0x400, 0);
        image
    }

    #[test]
    fn exports_import_by_name_with_name_table_hints() {
        // `value`'s entry lies in .data; the third function has no name.
        let image = dll(&["run", "value"], &[0x1000, 0x2000, 0x1010]);
        assert!(is_dll(&image));
        let imports = import_library(&image).unwrap().unwrap();
        assert_eq!(imports.name, "t.dll");
        assert_eq!(imports.exports, ["run", "value"]);
        let archive = bald_coff_archive::Archive::parse(&imports.archive).unwrap();
        let index: Vec<&[u8]> = archive.index.iter().map(|(symbol, _)| *symbol).collect();
        assert!(index.contains(&b"run".as_slice()));
        assert!(index.contains(&b"__imp_value".as_slice()));
        // DATA: no thunk.
        assert!(!index.contains(&b"value".as_slice()));
        let hints: Vec<(String, u16)> = archive
            .members
            .iter()
            .filter_map(|(_, member)| match member {
                bald_coff_archive::Member::Import(body) => {
                    let import = bald_coff_archive::parse_short_import(body).ok()?;
                    Some((import.name.to_string(), import.ordinal_or_hint))
                }
                bald_coff_archive::Member::Coff(_)
                | bald_coff_archive::Member::Thin(_)
                | bald_coff_archive::Member::Meta => None,
            })
            .collect();
        assert_eq!(hints, [("run".to_owned(), 0), ("value".to_owned(), 1)]);
    }

    fn ordinal(image: &mut [u8], name: usize, index: u16) {
        let rva = super::u32_at(image, 0x200 + 36).unwrap();
        let at = 0x200 + (rva - 0x3000) as usize + name * 2;
        image[at..at + 2].copy_from_slice(&index.to_le_bytes());
    }

    fn import_types(image: &[u8]) -> Vec<(String, u16, u16)> {
        let imports = import_library(image).unwrap().unwrap();
        let archive = bald_coff_archive::Archive::parse(&imports.archive).unwrap();
        archive
            .members
            .iter()
            .filter_map(|(_, member)| match member {
                bald_coff_archive::Member::Import(body) => {
                    let import = bald_coff_archive::parse_short_import(body).unwrap();
                    Some((
                        import.name.to_string(),
                        import.import_type,
                        import.ordinal_or_hint,
                    ))
                }
                bald_coff_archive::Member::Coff(_)
                | bald_coff_archive::Member::Thin(_)
                | bald_coff_archive::Member::Meta => None,
            })
            .collect()
    }

    #[test]
    fn named_exports_use_ordinals_for_classification_but_names_for_hints() {
        let mut image = dll(&["run", "value"], &[0x2000, 0, 0, 0x1000]);
        ordinal(&mut image, 0, 3);
        ordinal(&mut image, 1, 0);
        assert_eq!(
            import_types(&image),
            [("run".into(), 0, 0), ("value".into(), 1, 1)]
        );

        let mut image = dll(&["alias_a", "alias_b"], &[0x2000]);
        ordinal(&mut image, 1, 0);
        assert_eq!(
            import_types(&image),
            [("alias_a".into(), 1, 0), ("alias_b".into(), 1, 1)]
        );
    }

    #[test]
    fn forwarders_in_readonly_data_retain_function_thunks() {
        let mut image = dll(&["forwarded"], &[0x3040]);
        let section = 0x58 + 240 + 2 * 40;
        image[section..section + 8].copy_from_slice(b".rdata\0\0");
        assert_eq!(import_types(&image), [("forwarded".into(), 0, 0)]);
    }

    #[test]
    fn section_permissions_classify_custom_names() {
        let mut image = dll(&["run", "value"], &[0x1000, 0x2000]);
        let sections = 0x58 + 240;
        image[sections..sections + 8].copy_from_slice(b".mycode\0");
        image[sections + 40..sections + 48].copy_from_slice(b".custom\0");
        assert_eq!(
            import_types(&image),
            [("run".into(), 0, 0), ("value".into(), 1, 1)]
        );
    }

    #[test]
    fn missing_ordinals_and_out_of_range_addresses_are_errors() {
        let mut image = dll(&["run"], &[0x1000]);
        ordinal(&mut image, 0, 1);
        assert!(
            import_library(&image)
                .err()
                .unwrap()
                .to_string()
                .contains("ordinal exceeds")
        );
        ordinal(&mut image, 0, 0);
        image[0x200 + 28..0x200 + 32].copy_from_slice(&0x3200u32.to_le_bytes());
        assert!(
            import_library(&image)
                .err()
                .unwrap()
                .to_string()
                .contains("export address")
        );
        image[0x200 + 36..0x200 + 40].copy_from_slice(&0x3200u32.to_le_bytes());
        assert!(import_library(&image).is_err());
    }

    #[test]
    fn table_rvas_are_independent_of_the_advertised_directory_extent() {
        for size in [1u32, 40] {
            let mut image = dll(&["run", "value"], &[0x1000, 0x2000]);
            image[0x58 + 116..0x58 + 120].copy_from_slice(&size.to_le_bytes());
            assert_eq!(
                import_types(&image),
                [("run".into(), 0, 0), ("value".into(), 1, 1)]
            );
        }
    }

    #[test]
    fn header_directory_can_refer_to_tables_in_sections() {
        let mut image = dll(&["run", "value"], &[0x1000, 0x2000]);
        image.copy_within(0x200..0x228, 0x1c0);
        image[0x58 + 112..0x58 + 116].copy_from_slice(&0x1c0u32.to_le_bytes());
        image[0x58 + 116..0x58 + 120].copy_from_slice(&40u32.to_le_bytes());
        assert_eq!(
            import_types(&image),
            [("run".into(), 0, 0), ("value".into(), 1, 1)]
        );
    }

    #[test]
    fn section_directory_can_refer_to_names_in_headers() {
        let mut image = dll(&["run"], &[0x1000]);
        let names = super::u32_at(&image, 0x200 + 32).unwrap();
        let at = 0x200 + (names - 0x3000) as usize;
        image[at..at + 4].copy_from_slice(&0x1c0u32.to_le_bytes());
        image[0x1c0..0x1c8].copy_from_slice(b"renamed\0");
        assert_eq!(import_types(&image), [("renamed".into(), 0, 0)]);
        // A claimed header range must not borrow bytes from a later section.
        image[0x58 + 60..0x58 + 64].copy_from_slice(&0x1c4u32.to_le_bytes());
        assert!(import_library(&image).is_err());
    }

    #[test]
    fn raw_data_supplies_extents_when_virtual_sizes_are_zero() {
        let mut image = dll(&["run", "value"], &[0x1000, 0x2000]);
        for section in 0..3 {
            let at = 0x58 + 240 + section * 40 + 8;
            image[at..at + 4].fill(0);
        }
        assert_eq!(
            import_types(&image),
            [("run".into(), 0, 0), ("value".into(), 1, 1)]
        );
    }

    #[test]
    fn malformed_images_fail_without_panicking() {
        let image = dll(&["run"], &[0x1000]);
        for len in [0, 2, 0x44, 0x100, 0x210, 0x230] {
            assert!(import_library(&image[..len]).is_err(), "{len}");
        }
        assert!(!is_dll(b"!<arch>\n"));
        let mut exe = image.clone();
        exe[0x44 + 19] = 0;
        assert!(!is_dll(&exe));
        // No exports: nothing to import.
        let mut empty = image;
        empty[0x58 + 116..0x58 + 120].fill(0);
        assert!(import_library(&empty).unwrap().is_none());
    }
    #[test]
    fn optional_headers_cannot_borrow_directory_fields_from_sections() {
        for size in [0u16, 2, 108, 110] {
            let mut image = dll(&["run"], &[0x1000]);
            image[0x54..0x56].copy_from_slice(&size.to_le_bytes());
            image[0x58 + 108..0x58 + 112].fill(0);
            assert!(import_library(&image).is_err(), "optional size {size}");
        }
    }

    #[test]
    fn declared_directory_count_must_fit_the_optional_header() {
        let mut image = dll(&["run"], &[0x1000]);
        image[0x58 + 108..0x58 + 112].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(import_library(&image).is_err());
    }

    #[test]
    fn export_directory_cannot_read_past_the_sections_raw_bytes() {
        let mut image = dll(&["run"], &[0x1000]);
        let section = 0x58 + 240 + 2 * 40;
        image[section + 16..section + 20].copy_from_slice(&40u32.to_le_bytes());
        assert!(import_library(&image).is_err());
    }

    #[test]
    fn the_entire_section_table_must_fit_even_without_exports() {
        let mut image = dll(&["run"], &[0x1000]);
        image[0x46..0x48].copy_from_slice(&u16::MAX.to_le_bytes());
        image[0x58 + 116..0x58 + 120].fill(0);
        assert!(import_library(&image).is_err());
    }
}
