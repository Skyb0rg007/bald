//! GNU's shared definition table for deferred DLL and DEF import providers.
use anyhow::{Context, Result};
use bald_coff_archive::{Archive, IMPORT_NAME_ORDINAL, Member, ShortImport, parse_short_import};
use bald_pe_definition_types::DefImport;
use bstr::BString;
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;

pub fn record(definitions: &mut Vec<(PathBuf, Vec<DefImport>)>, path: &std::path::Path, imports: &[DefImport]) {
    if !imports.is_empty() {
        definitions.push((path.to_path_buf(), imports.to_vec()));
    }
}

#[derive(Clone, PartialEq, Eq, Hash)]
struct Binding {
    symbol: BString,
    module: BString,
    name: BString,
    ordinal: Option<u16>,
}
impl Binding {
    fn definition(import: &DefImport, machine: u16) -> Self {
        let symbol = import.symbol();
        let symbol = if machine == 0x14c && !symbol.starts_with(b"@") {
            [b"_".as_slice(), symbol].concat().into()
        } else {
            symbol.to_owned()
        };
        Self {
            symbol,
            module: import.module.clone(),
            name: if import.ordinal.is_some() {
                BString::default()
            } else {
                import.its_name.as_ref().or(import.name.as_ref()).cloned().unwrap_or_default()
            },
            ordinal: import.ordinal,
        }
    }
    fn short(import: ShortImport) -> Self {
        let ordinal = (u16::from(import.name_type) == IMPORT_NAME_ORDINAL).then_some(import.ordinal_or_hint);
        Self {
            symbol: import.name,
            module: import.dll,
            name: if ordinal.is_some() { BString::default() } else { import.import_name },
            ordinal,
        }
    }
}

fn filter_archive(name: &[u8], bytes: &[u8], keep: impl Fn(Binding) -> bool) -> Result<Option<Vec<u8>>> {
    let archive = Archive::parse(bytes)?;
    let mut members = Vec::new();
    let mut positions = HashMap::new();
    let mut changed = false;
    for (offset, member) in archive.members {
        let data = match member {
            Member::Import(data) => {
                if !keep(Binding::short(parse_short_import(data)?)) {
                    changed = true;
                    continue;
                }
                data
            }
            Member::Coff(data) => data,
            Member::Meta => continue,
            Member::Thin(_) => anyhow::bail!("generated DLL import archive contains a thin member"),
        };
        positions.insert(offset, members.len());
        members.push(data.to_vec());
    }
    if !changed {
        return Ok(None);
    }
    let index = archive
        .index
        .into_iter()
        .filter_map(|(name, offset)| positions.get(&offset).map(|&member| (name.to_vec(), member)))
        .collect::<Vec<_>>();
    Ok(Some(bald_pe_implib_archive::write(name, &members, &index)?))
}

/// A name's binding to each DLL retains its first target; the last distinct
/// DLL wins. Ordinary archives precede all these deferred providers.
/// The extra metadata work runs only when a DEF contains IMPORTS entries.
pub fn definitions<'a>(
    dlls: &mut Vec<(BString, PathBuf, &'a [u8])>,
    definitions: &[(PathBuf, Vec<DefImport>)],
    inputs: &[PathBuf],
    machine: u16,
    mut retain: impl FnMut(Vec<u8>) -> &'a [u8],
) -> Result<()> {
    let mut positions = HashMap::new();
    for (index, path) in inputs.iter().enumerate() {
        positions.entry(path).or_insert(index);
    }
    let mut events = dlls
        .iter()
        .enumerate()
        .map(|(index, (_, path, _))| {
            Ok((*positions.get(path).context("direct DLL input event disappeared")?, true, index))
        })
        .chain(definitions.iter().enumerate().map(|(index, (path, _))| {
            Ok((*positions.get(path).context("module-definition input event disappeared")?, false, index))
        }))
        .collect::<Result<Vec<_>>>()?;
    events.sort_by_key(|(rank, _, _)| *rank);
    let mut seen = HashSet::new();
    let mut winners = HashMap::new();
    for (event, &(_, dll, index)) in events.iter().enumerate() {
        let bindings = if dll {
            Archive::parse(dlls[index].2)?
                .members
                .into_iter()
                .filter_map(|(_, member)| match member {
                    Member::Import(data) => Some(parse_short_import(data).map(Binding::short)),
                    Member::Coff(_) | Member::Thin(_) | Member::Meta => None,
                })
                .collect::<Result<Vec<_>>>()?
        } else {
            definitions[index].1.iter().map(|import| Binding::definition(import, machine)).collect()
        };
        for binding in bindings {
            if seen.insert((binding.symbol.clone(), binding.module.clone())) {
                winners.insert(binding.symbol.clone(), (event, binding));
            }
        }
    }
    let mut output = Vec::new();
    for (event, &(_, dll, index)) in events.iter().enumerate() {
        let keep = |binding: &Binding| {
            winners.get(&binding.symbol).is_some_and(|(winner, target)| *winner == event && target == binding)
        };
        if dll {
            let (name, path, bytes) = &dlls[index];
            let filtered = filter_archive(name, bytes, |binding| keep(&binding))?;
            let bytes = filtered.map(&mut retain).unwrap_or(bytes);
            output.push((name.clone(), path.clone(), bytes));
        } else {
            let (path, imports) = &definitions[index];
            let selected = imports
                .iter()
                .filter(|import| keep(&Binding::definition(import, machine)))
                .cloned()
                .collect::<Vec<_>>();
            for (name, archive) in super::definition_imports(machine, &selected)? {
                let member = format!("<IMPORTS {}:{name}>", path.display()).into();
                output.push((name, member, retain(archive)));
            }
        }
    }
    *dlls = output;
    Ok(())
}
