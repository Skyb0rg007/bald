//! GNU ld's direct linking to a DLL (`pe_implied_import_dll`): a MinGW link
//! may name a DLL where it would name its import library. ld reads the
//! DLL's export table and imports from it as from an import library; bald
//! writes that import library, so the DLL links exactly like one.

use anyhow::{Context, Result, bail};
use bald_pe_write_types::ExportSymbol;

const IMAGE_FILE_DLL: u16 = 0x2000;

/// A DLL's import library, as GNU ld would import from the DLL.
pub struct DllImports {
    /// The DLL's own name, from its export directory: what the image will
    /// import from, whatever the file is called.
    pub name: String,
    pub archive: Vec<u8>,
    /// The names it exports, in name-table order.
    pub exports: Vec<String>,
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

/// The machine of a PE image, DLL or not.
pub fn image_machine(data: &[u8]) -> Option<u16> {
    u16_at(data, file_header(data)?)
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
/// importable. An export is DATA when the function-table entry at its name
/// index (ld's indexing, not the ordinal table's) lies in the `.data`,
/// `.rdata` or `.bss` section; a forwarder is an export like any other.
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
    data.get(section_table..section_table + sections * 40)
        .context(MALFORMED)?;
    if directory_count == 0 {
        return Ok(None);
    }
    let directories = optional + directories;
    let export_rva = u32_at(data, directories + 4).context(MALFORMED)?;
    let mut export_size = u32_at(data, directories + 8).context(MALFORMED)?;
    if export_size == 0 {
        return Ok(None);
    }
    // The sections ld classifies exports by, each the last of its name.
    let (mut data_range, mut rdata, mut bss) = ((0, 0), (0, 0), (0, 0));
    let mut export_at = None;
    for i in 0..sections {
        let at = section_table + 40 * i;
        let name = data.get(at..at + 8).context(MALFORMED)?;
        let name = &name[..name.iter().position(|&b| b == 0).unwrap_or(8)];
        let size = u32_at(data, at + 8).context(MALFORMED)?;
        let address = u32_at(data, at + 12).context(MALFORMED)?;
        let raw_size = u32_at(data, at + 16).context(MALFORMED)?;
        let raw = u32_at(data, at + 20).context(MALFORMED)?;
        let range = (
            address,
            address
                .checked_add(size)
                .context("PE section address range overflows")?,
        );
        match name {
            b".data" => data_range = range,
            b".rdata" => rdata = range,
            b".bss" => bss = range,
            _ => {}
        }
        if export_at.is_none() && address <= export_rva && export_rva - address < size {
            export_at = Some(raw as usize + (export_rva - address) as usize);
            let delta = export_rva - address;
            let remaining = raw_size
                .checked_sub(delta)
                .context("PE export directory lies outside section raw bytes")?;
            export_size = export_size.min(size - delta).min(remaining);
        }
    }
    let export_at = export_at.context("the PE export directory lies in no section")?;
    let table = export_at
        .checked_add(export_size as usize)
        .and_then(|end| data.get(export_at..end))
        .context("the PE export directory runs past the end of the file")?;
    // ld reads every table through the directory's own bytes.
    let offset = |rva: u32| rva.checked_sub(export_rva).map(|at| at as usize);
    let word = |rva: u32| offset(rva).and_then(|at| u32_at(table, at));
    let string = |rva: u32| -> Result<&str> {
        let bytes = offset(rva)
            .and_then(|at| table.get(at..))
            .context(MALFORMED)?;
        let end = bytes.iter().position(|&b| b == 0).context(MALFORMED)?;
        std::str::from_utf8(&bytes[..end])
            .map_err(|_| bald_error::unsupported("a PE export name is not UTF-8"))
    };
    let name = string(u32_at(table, 12).context(MALFORMED)?)
        .context("cannot read the DLL name in its export directory")?;
    let count = u32_at(table, 24).context(MALFORMED)?;
    let functions = u32_at(table, 28).context(MALFORMED)?;
    let names = u32_at(table, 32).context(MALFORMED)?;
    let within = |rva: u32, (start, end): (u32, u32)| rva >= start && rva < end;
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
        let function = entry(functions).unwrap_or(0);
        exports.push(ExportSymbol {
            name: export.to_owned(),
            symbol: None,
            // The hint, which ld keeps to 16 bits.
            ordinal: i as u16,
            is_data: within(function, data_range)
                || within(function, rdata)
                || within(function, bss),
            noname: false,
            private: false,
            forwarder: None,
        });
    }
    let archive = bald_pe_implib::dll_import_library(machine, name, &exports)?;
    Ok(Some(DllImports {
        name: name.to_owned(),
        archive,
        exports: exports.into_iter().map(|export| export.name).collect(),
    }))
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
                    Some((import.name.clone(), import.ordinal_or_hint))
                }
                _ => None,
            })
            .collect();
        assert_eq!(hints, [("run".to_owned(), 0), ("value".to_owned(), 1)]);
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
