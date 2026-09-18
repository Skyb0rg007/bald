//! Embedded CodeView type merging. Object-file indices share one namespace;
//! PDB types (TPI) and item IDs (IPI) have independent index spaces.
//!
//! Wire layouts: Microsoft cvinfo.h and LLVM's CodeViewTypes/TpiStream docs.
//! Unknown records are rejected rather than copying potentially stale indices.

use bald_pdb_type_parallel as parallel;
mod precomp;
pub use bald_codeview_reindex as reindex;

use crate::Module;
use crate::type_server::{Dependency, Server};
use anyhow::{Context, Result, ensure};
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};

pub use bald_codeview_types::*;

#[cfg(test)]
pub fn merge(modules: &[Module<'_>], output_dir: Option<&Path>) -> Result<Merged> {
    merge_timed(modules, output_dir, &mut |_| {})
}

pub fn merge_timed(
    modules: &[Module<'_>],
    output_dir: Option<&Path>,
    phase: &mut dyn FnMut(&str),
) -> Result<Merged> {
    let sources: Vec<_> = modules
        .iter()
        .map(|module| crate::TypeSource {
            name: &module.name,
            types: module.types,
        })
        .collect();
    merge_sources_timed(&sources, output_dir, phase)
}

pub fn merge_sources_timed(
    modules: &[crate::TypeSource<'_>],
    output_dir: Option<&Path>,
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
        && let Some(merged) = parallel::merge(modules, output_dir, phase)?
    {
        #[cfg(test)]
        {
            let scalar = merge_sequential(modules, output_dir)?;
            assert_eq!(merged.types.bytes, scalar.types.bytes);
            assert_eq!(merged.ids.bytes, scalar.ids.bytes);
            for (parallel, scalar) in merged.maps.iter().zip(&scalar.maps) {
                assert_eq!(parallel.records, scalar.records);
                assert_eq!(parallel.id_start, scalar.id_start);
            }
        }
        return Ok(merged);
    }
    merge_sequential(modules, output_dir)
}

pub fn merge_sequential(
    modules: &[crate::TypeSource<'_>],
    output_dir: Option<&Path>,
) -> Result<Merged> {
    let mut tpi = Table::default();
    let mut ipi = Table::default();
    let plan = precomp::Plan::new(modules)?;
    let mut maps = vec![Map::default(); modules.len()];
    // Microsoft CRT PDBs use a sentinel GUID, so identity alone is not a cache
    // key. Retain the resolved path and validate every dependency's GUID/age.
    let mut servers: FxHashMap<PathBuf, ([u8; 16], u32, Map)> = FxHashMap::default();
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
                let path = dependency.resolve(module.name, output_dir)?;
                if let Some((guid, age, map)) = servers.get(&path) {
                    dependency.validate(*guid, *age)?;
                    return Ok(map.clone());
                }
                let bytes = std::fs::read(&path)
                    .with_context(|| format!("reading type-server `{}`", path.display()))?;
                let server = Server::read(&bytes)
                    .with_context(|| format!("reading type-server `{}`", path.display()))?;
                dependency.validate(server.guid, server.age)?;
                let mut records = Vec::with_capacity(server.types.len() + server.ids.len());
                let mut references = Vec::new();
                for (bytes, expected) in server
                    .types
                    .iter()
                    .map(|r| (r, Space::Type))
                    .chain(server.ids.iter().map(|r| (r, Space::Id)))
                {
                    let record = parse_record(bytes, &mut references)?;
                    ensure!(
                        record.space == expected,
                        "type-server record is in the wrong TPI/IPI namespace"
                    );
                    records.push(record);
                }
                let start = server.types.len();
                let values = merge_records(&records, &references, Some(start), &mut tpi, &mut ipi)?;
                let map = Map {
                    records: values.into(),
                    id_start: Some(start),
                };
                servers.insert(path, (server.guid, server.age, map.clone()));
                return Ok(map);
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
                if precomp::is_end(bytes) {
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
    Ok(Merged {
        maps,
        types: tpi.records,
        ids: ipi.records,
    })
}
