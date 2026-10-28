//! Embedded CodeView type merging. Object-file indices share one namespace;
//! PDB types (TPI) and item IDs (IPI) have independent index spaces.
//!
//! Wire layouts: Microsoft cvinfo.h and LLVM's CodeViewTypes/TpiStream docs.
//! Unknown records are rejected rather than copying potentially stale indices.

use bald_pdb_type_parallel as parallel;
mod precomp;

use crate::type_server::{Dependency, Server};
use anyhow::{Context, Result, ensure};
use bald_pdb_model::Module;
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};

use bald_codeview_types::{
    FIRST, Index, Map, Merged, Record, Space, Table, cstring_end, is_precompiled_end,
    merge_records, merge_records_seeded, parse_record, record_iter, u32_at,
};

#[cfg(test)]
pub(crate) fn merge(modules: &[Module<'_>], output_dir: Option<&Path>) -> Result<Merged> {
    merge_timed(modules, output_dir, &mut |_| {})
}

pub fn merge_timed(
    modules: &[Module<'_>],
    output_dir: Option<&Path>,
    phase: &mut dyn FnMut(&str),
) -> Result<Merged> {
    let sources: Vec<_> = modules
        .iter()
        .map(|module| bald_pdb_model::TypeSource {
            name: &module.name,
            types: module.types,
        })
        .collect();
    merge_sources_timed(&sources, output_dir, phase)
}

pub fn merge_sources_timed(
    modules: &[bald_pdb_model::TypeSource<'_>],
    output_dir: Option<&Path>,
    phase: &mut dyn FnMut(&str),
) -> Result<Merged> {
    merge_sources_with_servers_timed(modules, output_dir, &[], phase)
}
pub fn merge_sources_with_servers_timed(
    modules: &[bald_pdb_model::TypeSource<'_>],
    output_dir: Option<&Path>,
    inputs: &[([u8; 16], PathBuf)],
    phase: &mut dyn FnMut(&str),
) -> Result<Merged> {
    if !modules.iter().any(|m| precomp::uses(m.types))
        && (cfg!(test)
            || (rayon::current_num_threads() > 1
                && modules
                    .iter()
                    .map(|module| module.types.len())
                    .fold(0usize, usize::saturating_add)
                    >= 32 * 1024 * 1024))
        && let Some(merged) = parallel::merge_with_servers(modules, output_dir, inputs, phase)?
    {
        #[cfg(test)]
        {
            let scalar = merge_sequential(modules, output_dir, inputs)?;
            assert_eq!(merged.types.bytes, scalar.types.bytes);
            assert_eq!(merged.ids.bytes, scalar.ids.bytes);
            for (parallel, scalar) in merged.maps.iter().zip(&scalar.maps) {
                assert_eq!(parallel.records, scalar.records);
                assert_eq!(parallel.id_start, scalar.id_start);
            }
        }
        return Ok(merged);
    }
    merge_sequential(modules, output_dir, inputs)
}

fn merge_sequential(
    modules: &[bald_pdb_model::TypeSource<'_>],
    output_dir: Option<&Path>,
    inputs: &[([u8; 16], PathBuf)],
) -> Result<Merged> {
    let mut tpi = Table::default();
    let mut ipi = Table::default();
    let plan = precomp::Plan::new(modules)?;
    let mut maps = vec![Map::default(); modules.len()];
    // Microsoft CRT PDBs use a sentinel GUID, so identity alone is not a cache
    // key. Retain the resolved path and validate every dependency's GUID/age.
    let mut servers: FxHashMap<PathBuf, ([u8; 16], u32, Map)> = FxHashMap::default();
    let mut unusable = Vec::new();
    for index in plan.order(modules.len()) {
        let module = &modules[index];
        let result = (|| -> Result<Map> {
            if module.types.is_empty() {
                return Ok(Map::default());
            }
            ensure!(
                u32_at(module.types, 0)? == 4,
                "unsupported CodeView type signature"
            );
            if let Some(dependency) = Dependency::parse(module.types)? {
                let map = (|| -> Result<Map> {
                    let path = dependency.resolve_with_inputs(module.name, output_dir, inputs)?;
                    if let Some((guid, age, map)) = servers.get(&path) {
                        dependency.validate(*guid, *age)?;
                        return Ok(map.clone());
                    }
                    let server = Server::load(&path)?;
                    dependency.validate(server.guid, server.age)?;
                    let mut references = Vec::new();
                    let records = server.parse_records(&mut references)?;
                    let start = server.types.len();
                    let values =
                        merge_records(&records, &references, Some(start), &mut tpi, &mut ipi)?;
                    let map = Map {
                        records: values.into(),
                        id_start: Some(start),
                    };
                    servers.insert(path, (server.guid, server.age, map.clone()));
                    Ok(map)
                })();
                // As lld-link and link.exe (LNK4099), link it without.
                return Ok(map.unwrap_or_else(|error| {
                    unusable.push((index, format!("{}: {error:#}", dependency.name)));
                    Map::default()
                }));
            }
            let (raw, prefix) = plan.input(index, module.types, &maps)?;
            let mut references = Vec::new();
            let mut records: Vec<_> = prefix
                .iter()
                .map(|index| Record {
                    bytes: &[],
                    refs_start: 0,
                    refs_len: 0,
                    space: index.space,
                })
                .collect();
            let mut has_end = false;
            for bytes in record_iter(raw) {
                let bytes = bytes?;
                if is_precompiled_end(bytes) {
                    ensure!(!has_end, "multiple LF_ENDPRECOMP records");
                    ensure!(bytes.len() == 8, "invalid LF_ENDPRECOMP record");
                    has_end = true;
                    records.push(Record {
                        bytes,
                        refs_start: 0,
                        refs_len: 0,
                        space: Space::Type,
                    });
                } else {
                    records.push(parse_record(bytes, &mut references)?);
                }
            }
            Ok(Map::embedded(merge_records_seeded(
                &records,
                &references,
                None,
                &mut tpi,
                &mut ipi,
                prefix,
            )?))
        })()
        .with_context(|| format!("{}: merging CodeView types", module.name))?;
        maps[index] = result;
    }
    unusable.sort_unstable();
    Ok(Merged {
        maps,
        types: tpi.records,
        ids: ipi.records,
        unusable,
    })
}
