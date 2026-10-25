//! GNU ld's direct linking to a DLL (`pe_implied_import_dll`): a MinGW link
//! may name a DLL where it would name its import library. ld reads the
//! DLL's export table and imports from it as from an import library; bald
//! writes that import library, so the DLL links exactly like one.

use anyhow::{Context, Result, bail};
use bald_pe_write_types::ExportSymbol;

mod rva;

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
    let string = |rva: u32| -> Result<&str> {
        let bytes = reader.bytes(rva).context(MALFORMED)?;
        let end = bytes.iter().position(|&b| b == 0).context(MALFORMED)?;
        std::str::from_utf8(&bytes[..end])
            .map_err(|_| bald_error::unsupported("a PE export name is not UTF-8"))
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
            name: export.to_owned().into(),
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
    let archive = bald_pe_implib::dll_import_library(machine, name.as_bytes(), &exports)?;
    Ok(Some(DllImports {
        name: name.to_owned(),
        archive,
        exports: exports
            .into_iter()
            .map(|export| export.name.to_string())
            .collect(),
    }))
}
