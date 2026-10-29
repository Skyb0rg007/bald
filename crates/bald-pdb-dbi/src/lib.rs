//! The DBI stream: module records, section contributions and map, source
//! files, the EC name table and the optional debug streams.
use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_pdb_model::{pad4, push16, put16, put32};
use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;

/// lld-link's first contribution of a module that has none of its own (the
/// linker module, or an import library's `<dll>` one): no section, size -1,
/// module -1.
pub const NO_CONTRIBUTION: [u8; 28] = [
    0xff, 0xff, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0, 0, 0, 0, 0xff, 0xff, 0, 0, 0, 0, 0, 0,
    0, 0, 0, 0,
];

/// One DBI module record.
pub struct DbiModule<'a> {
    pub module_name: &'a str,
    pub obj_name: &'a str,
    /// Its stream, or none (an import library's `<dll>` module).
    pub stream: Option<u16>,
    pub symbols_size: u32,
    pub c13_size: u32,
    pub sources: &'a [String],
    /// Its first section contribution's record; zeros when `None`.
    pub first: Option<[u8; 28]>,
    /// Its PDB file's EC name: 1, the linker module's PDB path, or 0.
    pub ec_name: u32,
}

pub struct DbiExtra<'a> {
    pub global_index: u16,
    pub section_contributions: Vec<u8>,
    pub section_map: Vec<u8>,
    /// The PDB path the linker module names in the EC table.
    pub linker_pdb: Option<&'a str>,
    /// The New FPO and FPO streams, for an image with x86 frame data.
    pub new_fpo: Option<u16>,
    pub old_fpo: Option<u16>,
}

pub fn dbi_stream(
    machine: u16,
    modules: &[DbiModule<'_>],
    extra: &DbiExtra<'_>,
) -> Result<Vec<u8>> {
    let mut out = vec![0u8; 64];
    for module in modules {
        let start = out.len();
        out.resize(start + 64, 0);
        if let Some(first) = &module.first {
            out[start + 4..start + 32].copy_from_slice(first);
        }
        put16(&mut out, start + 34, module.stream.unwrap_or(u16::MAX));
        put32(&mut out, start + 36, module.symbols_size);
        put32(&mut out, start + 44, module.c13_size);
        put16(
            &mut out,
            start + 48,
            u16::try_from(module.sources.len())
                .map_err(|e| int_context(e, "too many source files in one PDB module"))?,
        );
        put32(&mut out, start + 60, module.ec_name);
        out.extend_from_slice(&bald_input_file_name::restore(
            module.module_name.as_bytes(),
        ));
        out.push(0);
        out.extend_from_slice(&bald_input_file_name::restore(module.obj_name.as_bytes()));
        out.push(0);
        pad4(&mut out);
    }

    let file_info = build_file_info(modules)?;
    let modules_size = out.len() - 64;
    put32(&mut out, 0, u32::MAX); // version signature
    put32(&mut out, 4, 19_990_903); // V70 DBI
    put32(&mut out, 8, 1); // age
    put16(&mut out, 12, extra.global_index); // globals stream
    // Build 14.11 in the new version format (the high bit), as lld-link
    // writes it.
    put16(&mut out, 14, 0x8e0b);
    put16(&mut out, 16, extra.global_index + 1); // publics stream
    put16(&mut out, 20, extra.global_index + 2); // symbol-record stream
    put32(
        &mut out,
        24,
        u32::try_from(modules_size).map_err(|e| int_context(e, "PDB module table is too large"))?,
    );
    put32(
        &mut out,
        36,
        u32::try_from(file_info.len())
            .map_err(|e| int_context(e, "PDB file table is too large"))?,
    );
    put32(
        &mut out,
        28,
        u32::try_from(extra.section_contributions.len())?,
    );
    put32(&mut out, 32, u32::try_from(extra.section_map.len())?);
    put32(&mut out, 48, 22); // eleven optional-debug stream indices
    // The EC name table (module NIs address it): the PDB path for the
    // linker module, else empty.
    let ec_names = extra.linker_pdb.map_or_else(
        || {
            vec![
                0xfe, 0xef, 0xfe, 0xef, 1, 0, 0, 0, 1, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0,
            ]
        },
        bald_pdb_linker::ec_names,
    );
    put32(
        &mut out,
        52,
        u32::try_from(ec_names.len())
            .map_err(|e| int_context(e, "PDB EC name table is too large"))?,
    );
    put16(&mut out, 58, machine);
    out.reserve(
        extra.section_contributions.len()
            + extra.section_map.len()
            + file_info.len()
            + ec_names.len()
            + 22,
    );
    out.extend_from_slice(&extra.section_contributions);
    out.extend_from_slice(&extra.section_map);
    out.extend_from_slice(&file_info);
    out.extend_from_slice(&ec_names);
    for i in 0..11 {
        push16(
            &mut out,
            match i {
                5 if !extra.section_map.is_empty() => extra.global_index + 3,
                0 => extra.old_fpo.unwrap_or(u16::MAX),
                9 => extra.new_fpo.unwrap_or(u16::MAX),
                _ => u16::MAX,
            },
        );
    }
    Ok(out)
}

/// Where each of the input contributions `inputs` keeps its data CRC in
/// the DBI stream `dbi`, as bytes from the stream's end, for patches that
/// rewrite it in place: its record in the contribution substream, whose
/// records `order` lists by index in the contributions (the inputs first),
/// and, for a module's first contribution, the copy in the module's
/// record; 0 where there is none.
pub fn crc_positions(
    dbi: &[u8],
    order: &[u32],
    inputs: &[bald_pdb_model::Contribution],
) -> Result<Vec<[usize; 2]>> {
    let at32 = |at: usize| -> Result<usize> {
        let bytes = dbi.get(at..at + 4).context("truncated DBI stream")?;
        Ok(u32::from_le_bytes(bytes.try_into().unwrap()) as usize)
    };
    let module_end = 64 + at32(24)?;
    let mut out = vec![[0; 2]; inputs.len()];
    for (k, &i) in order.iter().enumerate() {
        if let Some(slot) = out.get_mut(i as usize) {
            slot[0] = dbi.len() - (module_end + 4 + 28 * k + 20);
        }
    }
    // Each module record's start, then its first input contribution's.
    let mut records = Vec::new();
    let mut at = 64;
    while at + 64 <= module_end {
        records.push(at);
        let name = string_end(dbi, at + 64)?;
        at = (string_end(dbi, name)? + 3) & !3;
    }
    let mut seen = vec![false; records.len()];
    for (slot, c) in out.iter_mut().zip(inputs) {
        let module = usize::from(c.module);
        if let Some(first) = seen.get_mut(module).filter(|seen| !**seen) {
            *first = true;
            slot[1] = dbi.len() - (records[module] + 4 + 20);
        }
    }
    Ok(out)
}

/// The offset just past the NUL that ends the string at `at`.
fn string_end(bytes: &[u8], at: usize) -> Result<usize> {
    let tail = bytes.get(at..).context("truncated DBI module record")?;
    let nul = tail
        .iter()
        .position(|&b| b == 0)
        .context("unterminated DBI module name")?;
    Ok(at + nul + 1)
}

#[inline(never)]
fn build_file_info(modules: &[DbiModule<'_>]) -> Result<Vec<u8>> {
    let total = modules.iter().try_fold(0usize, |total, module| {
        total
            .checked_add(module.sources.len())
            .context("PDB source-file count overflows usize")
    })?;
    let mut out = Vec::new();
    push16(
        &mut out,
        u16::try_from(modules.len()).map_err(|e| int_context(e, "PDB module count exceeds u16"))?,
    );
    // NumSourceFiles is a legacy, saturated count of unique names. Readers
    // derive the actual offset-array length from the per-module file counts.
    push16(&mut out, 0);
    for index in 0..modules.len() {
        push16(
            &mut out,
            u16::try_from(index).map_err(|e| int_context(e, "PDB module index exceeds u16"))?,
        );
    }
    for module in modules {
        push16(
            &mut out,
            u16::try_from(module.sources.len())
                .map_err(|e| int_context(e, "PDB module source-file count exceeds u16"))?,
        );
    }
    let offsets_at = out.len();
    let offsets_size = total
        .checked_mul(4)
        .context("PDB source-file offset table overflows usize")?;
    let offsets_end = offsets_at
        .checked_add(offsets_size)
        .context("PDB source-file offset table overflows usize")?;
    out.resize(offsets_end, 0);
    let mut name_bytes = Vec::new();
    let mut names = FxHashMap::default();
    let mut index = 0usize;
    for module in modules {
        for source in module.sources {
            let offset = match names.entry(source.as_str()) {
                Entry::Occupied(entry) => *entry.get(),
                Entry::Vacant(entry) => {
                    let offset = u32::try_from(name_bytes.len())
                        .map_err(|e| int_context(e, "PDB source names exceed 4 GiB"))?;
                    entry.insert(offset);
                    name_bytes.extend_from_slice(&bald_input_file_name::restore(source.as_bytes()));
                    name_bytes.push(0);
                    offset
                }
            };
            put32(&mut out, offsets_at + index * 4, offset);
            index += 1;
        }
    }
    put16(&mut out, 2, names.len().min(u16::MAX as usize) as u16);
    out.extend_from_slice(&name_bytes);
    pad4(&mut out);
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn source_file_table_supports_more_than_u16_total_references() {
        let sources: Vec<String> = (0..40_000).map(|n| format!("{n}.h")).collect();
        let modules: Vec<_> = (0..2)
            .map(|_| DbiModule {
                module_name: "m.obj",
                obj_name: "m.obj",
                stream: None,
                symbols_size: 0,
                c13_size: 0,
                sources: &sources,
                first: None,
                ec_name: 0,
            })
            .collect();
        let table = build_file_info(&modules).unwrap();
        let read16 = |at| u16::from_le_bytes(table[at..at + 2].try_into().unwrap());
        assert_eq!(read16(0), 2);
        assert_eq!(read16(2), 40_000);
        assert_eq!((read16(4), read16(6)), (0, 1));
        assert_eq!((read16(8), read16(10)), (40_000, 40_000));
        let names_at = 12 + 80_000 * 4;
        for i in 0..40_000 {
            let at = 12 + i * 4;
            let offset = u32::from_le_bytes(table[at..at + 4].try_into().unwrap()) as usize;
            assert_eq!(&table[at..at + 4], &table[at + 160_000..at + 160_004]);
            assert!(table[names_at + offset..].starts_with(format!("{i}.h\0").as_bytes()));
        }
    }
}
