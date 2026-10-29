//! A patch's edits of the modules lld-link writes for the linker: import
//! thunks' `Import:<dll>` modules, and the `* Linker *` module's records
//! and contributions, in a patch's PDB streams.
use crate::{LinkerEdits, append_thunks, import_stream, modules};
use anyhow::{Context, Result};
use bald_codeview_types::{u16_at, u32_at};
use bald_error::implementation::integer_context as int_context;
use bald_pdb_incremental_edits::edits::{module_count, module_record};
use bald_pdb_model::{Contribution, ImportThunk, put32};
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

/// A new DBI module record: its module and object names, stream and source
/// file count.
pub type ModuleRecord<'a> = ((&'a str, &'a str), u16, u16);

/// New import thunks of DLLs the PDB has no module for yet: per DLL, its
/// module names and thunks.
pub struct Thunks {
    dlls: Vec<(String, String, String, Vec<ImportThunk>, u32)>,
}

impl Thunks {
    pub fn is_empty(&self) -> bool {
        self.dlls.is_empty()
    }

    /// The DBI records of their modules, `<dll>` (no stream) then
    /// `Import:<dll>` (the next of the streams from `first`), each pair.
    pub fn records(&self, first: usize) -> Result<Vec<ModuleRecord<'_>>> {
        let mut out = Vec::new();
        for (j, (dll, import, library, _, _)) in self.dlls.iter().enumerate() {
            let stream =
                u16::try_from(first + j).map_err(|e| int_context(e, "too many PDB streams"))?;
            out.push(((dll.as_str(), library.as_str()), u16::MAX, 0));
            out.push(((import.as_str(), library.as_str()), stream, 0));
        }
        Ok(out)
    }

    /// Their streams, and the sizes and first contributions of the modules
    /// `records` added.
    pub fn write(
        &self,
        dbi: &mut [u8],
        streams: &mut BTreeMap<usize, Vec<u8>>,
        first: usize,
        edits: &LinkerEdits,
    ) -> Result<()> {
        let names = modules(dbi)?;
        for (j, (dll, import, _, thunks, characteristics)) in self.dlls.iter().enumerate() {
            let index = names
                .iter()
                .rposition(|(name, _)| name == import)
                .context("an import module was not added")?;
            let (stream, size) = import_stream(edits.machine, dll, thunks)?;
            streams.insert(first + j, stream);
            let at = module_record(dbi, index - 1)?;
            put32(dbi, at + 36, 0);
            dbi[at + 4..at + 32].copy_from_slice(&bald_pdb_dbi::NO_CONTRIBUTION);
            let at = module_record(dbi, index)?;
            put32(dbi, at + 36, size);
            set_first(dbi, at, index, thunks, *characteristics)?;
        }
        Ok(())
    }
}

/// An import module's first contribution: its last thunk's, as lld-link's.
fn set_first(
    dbi: &mut [u8],
    at: usize,
    module: usize,
    thunks: &[ImportThunk],
    characteristics: u32,
) -> Result<()> {
    if let Some(thunk) = thunks.last() {
        let first = bald_pdb_sections::sections::contribution(&Contribution {
            module: u16::try_from(module)?,
            section: thunk.section,
            offset: thunk.offset,
            size: u32::from(thunk.size),
            characteristics,
            data_crc: 0,
        });
        dbi[at + 4..at + 32].copy_from_slice(&first);
    }
    Ok(())
}

/// Append the new thunks of DLLs the PDB has modules for to them; the
/// others are left to `Thunks`.
pub fn existing_thunks(
    reader: &bald_pdb_msf::msf::Reader<'_>,
    dbi: &mut [u8],
    edits: &LinkerEdits,
    streams: &mut BTreeMap<usize, Vec<u8>>,
) -> Result<Thunks> {
    let mut new = Thunks { dlls: Vec::new() };
    if edits.thunks.is_empty() {
        return Ok(new);
    }
    let names = modules(dbi)?;
    let mut appended: BTreeMap<usize, Vec<ImportThunk>> = BTreeMap::new();
    let mut by_module = None;
    for thunk in &edits.thunks {
        // A new DLL was already proved absent from the immutable DBI names.
        if new.dlls.len() == 1 && new.dlls[0].0.eq_ignore_ascii_case(&thunk.dll) {
            new.dlls[0].3.push(thunk.thunk.clone());
            continue;
        }
        if names.len() + new.dlls.len() > 32 && by_module.is_none() && edits.thunks.len() > 16 {
            let mut index = FxHashMap::default();
            let modules = names
                .iter()
                .map(|(name, _)| name.as_str())
                .chain(new.dlls.iter().map(|dll| dll.1.as_str()));
            for (i, name) in modules.enumerate() {
                if name
                    .as_bytes()
                    .get(..7)
                    .is_some_and(|p| p.eq_ignore_ascii_case(b"Import:"))
                {
                    index.entry(name.to_ascii_lowercase()).or_insert(i);
                }
            }
            by_module = Some(index);
        }
        let mut module = Some(format!("Import:{}", thunk.dll));
        let index = if let Some(by_module) = &mut by_module {
            let mut key = module.take().unwrap();
            key.make_ascii_lowercase();
            *by_module.entry(key).or_insert(names.len() + new.dlls.len())
        } else {
            let module = module.as_deref().unwrap();
            names
                .iter()
                .position(|(name, _)| name.eq_ignore_ascii_case(module))
                .or_else(|| {
                    new.dlls
                        .iter()
                        .position(|dll| dll.1.eq_ignore_ascii_case(module))
                        .map(|i| names.len() + i)
                })
                .unwrap_or(names.len() + new.dlls.len())
        };
        if index < names.len() {
            appended.entry(index).or_default().push(thunk.thunk.clone());
        } else if let Some(dll) = new.dlls.get_mut(index - names.len()) {
            dll.3.push(thunk.thunk.clone());
        } else {
            new.dlls.push((
                thunk.dll.clone(),
                module.unwrap_or_else(|| format!("Import:{}", thunk.dll)),
                thunk.library.clone(),
                vec![thunk.thunk.clone()],
                thunk.characteristics,
            ));
        }
    }
    for (index, thunks) in appended {
        let at = module_record(dbi, index)?;
        let stream_index = usize::from(u16_at(dbi, at + 34)?);
        let old = match streams.remove(&stream_index) {
            Some(old) => old,
            None => reader
                .stream(stream_index)?
                .context("missing import module")?,
        };
        let dll = &names[index].0["Import:".len()..];
        let size = u32_at(dbi, at + 36)? as usize;
        let (stream, size) = append_thunks(&old, size, edits.machine, dll, &thunks)?;
        streams.insert(stream_index, stream);
        put32(dbi, at + 36, size);
        let characteristics = u32_at(dbi, at + 16)?;
        set_first(dbi, at, index, &thunks, characteristics)?;
    }
    Ok(new)
}

/// The linker module's contributions after the patch: those of module
/// `old` in the DBI's contribution array `sc` but `edits`' removed ones,
/// and its added ones, as the linker module's index now in `dbi`.
pub fn contributions(
    sc: &[u8],
    old: usize,
    edits: &LinkerEdits,
    dbi: &[u8],
) -> Result<Vec<Contribution>> {
    let module = u16::try_from(module_count(dbi)? - 1)?;
    let removed: rustc_hash::FxHashSet<(u16, u32, u32)> = edits
        .removed
        .iter()
        .map(|c| (c.section, c.offset, c.size))
        .collect();
    let mut out = Vec::new();
    for entry in sc.as_chunks::<28>().0 {
        if usize::from(u16_at(entry, 16)?) != old {
            continue;
        }
        let (section, offset, size) = (u16_at(entry, 0)?, u32_at(entry, 4)?, u32_at(entry, 8)?);
        if !removed.contains(&(section, offset, size)) {
            out.push(Contribution {
                module,
                section,
                offset,
                size,
                characteristics: u32_at(entry, 12)?,
                data_crc: u32_at(entry, 20)?,
            });
        }
    }
    out.extend(edits.added.iter().map(|&c| Contribution { module, ..c }));
    out.sort_unstable_by_key(|c| (c.section, c.offset, c.size));
    out.dedup();
    Ok(out)
}

/// Bring the linker module's sections and groups up to date.
pub fn refresh(
    reader: &bald_pdb_msf::msf::Reader<'_>,
    dbi: &mut [u8],
    streams: &mut BTreeMap<usize, Vec<u8>>,
    sections: Option<bald_pdb_incremental_edits::sections::Sections<'_>>,
    sizes: &[(u16, u32, u32, u32)],
    groups: &[bald_pdb_model::CoffGroup],
) -> Result<()> {
    if sections.is_none() && groups.is_empty() && sizes.iter().all(|s| s.2 == s.3) {
        return Ok(());
    }
    let at = module_record(dbi, module_count(dbi)? - 1)?;
    let index = usize::from(u16_at(dbi, at + 34)?);
    let old = match streams.get(&index) {
        Some(old) => old.clone(),
        None => reader.stream(index)?.context("missing linker module")?,
    };
    let size = u32_at(dbi, at + 36)? as usize;
    if let Some((new, size)) = crate::linker_stream(&old, size, sections, sizes, groups)? {
        put32(dbi, at + 36, size);
        streams.insert(index, new);
    }
    Ok(())
}
