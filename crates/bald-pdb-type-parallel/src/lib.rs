//! Parallel structural type grouping, followed by exact remapped-record checks.
//!
//! Fingerprints only propose equivalence classes. A mismatch falls back to the
//! scalar merger; malformed references and cycles remain errors. Postorder ranks
//! preserve the scalar merger's first-encounter ordering, including forward edges.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::*;
use bald_parallel_write::{SharedMut, UninitVec};
use bald_pdb_model::*;
use bald_pdb_type_server::type_server::{Dependency, Server};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHasher};
use std::{
    hash::{Hash, Hasher},
    path::{Path, PathBuf},
};

struct Source<'a> {
    name: &'a str,
    input: Input<'a>,
}
enum Input<'a> {
    Embedded(&'a [u8]),
    Server(Server),
}
struct Parsed<'a> {
    records: Vec<Record<'a>>,
    references: Vec<Reference>,
    id_start: Option<usize>,
    order: Vec<usize>,
    hashes: Vec<u64>,
}
#[derive(Clone, Copy)]
struct Entry {
    hash: u64,
    rank: u32,
}

fn dependency(value: u32, space: Space, id_start: Option<usize>) -> usize {
    (value - FIRST) as usize
        + if space == Space::Id {
            id_start.unwrap_or(0)
        } else {
            0
        }
}

fn normalized(record: &Record<'_>, bytes: &mut Vec<u8>) -> Result<()> {
    bytes.clear();
    bytes.extend_from_slice(record.bytes);
    let padding = (4 - bytes.len() % 4) % 4;
    for n in (1..=padding).rev() {
        bytes.push(0xf0 + n as u8);
    }
    let length = u16::try_from(bytes.len() - 2).context("PDB type record is too large")?;
    put16(bytes, 0, length);
    Ok(())
}

fn fingerprint(parsed: &mut Parsed<'_>) -> Result<()> {
    let mut states = vec![0u8; parsed.records.len()];
    parsed.hashes.resize(parsed.records.len(), 0);
    let mut stack = Vec::new();
    let mut bytes = Vec::new();
    for root in 0..parsed.records.len() {
        if states[root] == 2 {
            continue;
        }
        stack.push((root, 0usize));
        states[root] = 1;
        while let Some((index, next_ref)) = stack.last_mut() {
            let index = *index;
            let record = &parsed.records[index];
            let refs = record.references(&parsed.references);
            if let Some(reference) = refs.get(*next_ref) {
                *next_ref += 1;
                let value = u32_at(record.bytes, reference.at as usize)?;
                if value < FIRST {
                    ensure!(
                        reference.space == Space::Type || value == 0,
                        "nonzero simple item ID {value:#x}"
                    );
                    continue;
                }
                let target = dependency(value, reference.space, parsed.id_start);
                let target_record = parsed
                    .records
                    .get(target)
                    .context("CodeView type index is out of range")?;
                ensure!(
                    target_record.space == reference.space,
                    "CodeView type/item index namespace mismatch"
                );
                ensure!(states[target] != 1, "CodeView type graph contains a cycle");
                if states[target] == 0 {
                    states[target] = 1;
                    stack.push((target, 0));
                }
                continue;
            }
            let normalized = if record.bytes.len().is_multiple_of(4) {
                record.bytes
            } else {
                normalized(record, &mut bytes)?;
                &bytes
            };
            let mut hash = FxHasher::default();
            let mut at = 0;
            for reference in refs {
                let offset = usize::from(reference.at);
                // Length-delimited byte spans preserve field boundaries while
                // replacing local indices with structural target identities.
                normalized[at..offset].hash(&mut hash);
                let value = u32_at(record.bytes, reference.at as usize)?;
                (reference.space == Space::Id).hash(&mut hash);
                (value < FIRST).hash(&mut hash);
                if value < FIRST {
                    value.hash(&mut hash);
                } else {
                    parsed.hashes[dependency(value, reference.space, parsed.id_start)]
                        .hash(&mut hash);
                }
                at = offset + 4;
            }
            normalized[at..].hash(&mut hash);
            // Reserve one bit for the output namespace. Even deliberately bad
            // fingerprints cannot merge types with item IDs.
            parsed.hashes[index] = (hash.finish() << 1) | u64::from(record.space == Space::Id);
            parsed.order.push(index);
            states[index] = 2;
            stack.pop();
        }
    }
    Ok(())
}

fn parse<'a>(source: &'a Source<'a>) -> Result<Option<Parsed<'a>>> {
    let mut references = Vec::new();
    let (records, id_start) = match &source.input {
        Input::Embedded(bytes) => {
            ensure!(
                u32_at(bytes, 0)? == 4,
                "unsupported CodeView type signature"
            );
            let mut records = Vec::new();
            for bytes in record_iter(&bytes[4..]) {
                let bytes = bytes?;
                if is_precompiled_end(bytes) {
                    return Ok(None);
                }
                records.push(parse_record(bytes, &mut references)?);
            }
            (records, None)
        }
        Input::Server(server) => {
            let records = server
                .types
                .iter()
                .map(|bytes| (bytes, Space::Type))
                .chain(server.ids.iter().map(|bytes| (bytes, Space::Id)))
                .map(|(bytes, expected)| {
                    let record = parse_record(bytes, &mut references)?;
                    ensure!(
                        record.space == expected,
                        "type-server record is in the wrong TPI/IPI namespace"
                    );
                    Ok(record)
                })
                .collect::<Result<Vec<_>>>()?;
            (records, Some(server.types.len()))
        }
    };
    let mut parsed = Parsed {
        records,
        references,
        id_start,
        order: Vec::new(),
        hashes: Vec::new(),
    };
    fingerprint(&mut parsed)?;
    Ok(Some(parsed))
}

fn remap_record(
    record: &Record<'_>,
    references: &[Reference],
    map: &Map,
    bytes: &mut Vec<u8>,
) -> Result<()> {
    normalized(record, bytes)?;
    for reference in record.references(references) {
        let value = map.remap(u32_at(bytes, reference.at as usize)?, reference.space)?;
        put32(bytes, reference.at as usize, value);
    }
    Ok(())
}

/// Compare the normalized/remapped record without first copying it into a
/// scratch buffer. Parsed references are ordered, disjoint four-byte fields.
fn matches_remapped(
    record: &Record<'_>,
    references: &[Reference],
    map: &Map,
    expected: &[u8],
) -> Result<bool> {
    let size = record.bytes.len().next_multiple_of(4);
    let length = u16::try_from(size - 2).context("PDB type record is too large")?;
    if expected.len() != size || expected[..2] != length.to_le_bytes() {
        return Ok(false);
    }
    let mut at = 2;
    for reference in record.references(references) {
        let offset = usize::from(reference.at);
        debug_assert!(offset >= at);
        if record.bytes[at..offset] != expected[at..offset]
            || map.remap(u32_at(record.bytes, offset)?, reference.space)?
                != u32_at(expected, offset)?
        {
            return Ok(false);
        }
        at = offset + 4;
    }
    if record.bytes[at..] != expected[at..record.bytes.len()] {
        return Ok(false);
    }
    Ok(expected[record.bytes.len()..]
        .iter()
        .enumerate()
        .all(|(i, &byte)| byte == 0xf0 + (size - record.bytes.len() - i) as u8))
}

fn concatenate(tables: Vec<Records>) -> Result<Records> {
    let size = tables.iter().try_fold(56usize, |size, table| {
        size.checked_add(table.bytes.len() - 56)
            .context("PDB type stream overflow")
    })?;
    ensure!(size <= u32::MAX as usize, "PDB type stream exceeds 4 GiB");
    let mut bytes = Vec::with_capacity(size);
    bytes.resize(56, 0);
    let mut offsets = Vec::with_capacity(tables.iter().map(Records::len).sum());
    for table in tables {
        let adjustment = (bytes.len() - 56) as u32;
        offsets.extend(table.offsets.into_iter().map(|offset| offset + adjustment));
        bytes.extend_from_slice(&table.bytes[56..]);
    }
    Ok(Records { bytes, offsets })
}

fn grouped(
    parsed: &[Parsed<'_>],
    force_collision: bool,
    phase: &mut dyn FnMut(&str),
) -> Result<Option<Merged>> {
    let mut starts = Vec::with_capacity(parsed.len());
    let mut total = 0usize;
    for source in parsed {
        starts.push(total);
        total = total
            .checked_add(source.records.len())
            .context("input type count overflow")?;
    }
    // The scalar path supports a larger total input count without a flattened
    // rank array. Output type-index limits apply independently in both paths.
    if total > u32::MAX as usize {
        return Ok(None);
    }
    let mut entries = UninitVec::new(total);
    let writer = entries.writer();
    parsed.par_iter().zip(&starts).for_each(|(source, &start)| {
        for (rank, &index) in source.order.iter().enumerate() {
            let entry = Entry {
                hash: if force_collision {
                    u64::from(source.records[index].space == Space::Id)
                } else {
                    source.hashes[index]
                },
                rank: (start + rank) as u32,
            };
            // SAFETY: prefix sums give each source a disjoint range, and its
            // postorder visits every record exactly once.
            unsafe { writer.write(start + rank, entry) };
        }
    });
    // SAFETY: the complete source ranges were initialized above.
    let entries = unsafe { entries.assume_init() };
    // Fingerprints only need their minimum input rank. Partition once into
    // independent hash tables instead of sorting every duplicate type record.
    const SHARDS: usize = 32;
    let batches: Vec<_> = entries
        .par_chunks(16384)
        .map(|batch| {
            let mut shards: [Vec<Entry>; SHARDS] = std::array::from_fn(|_| Vec::new());
            for &entry in batch {
                shards[(entry.hash >> 59) as usize].push(entry);
            }
            shards
        })
        .collect();
    drop(entries);
    let mut representatives = vec![0u32; total];
    let writer = SharedMut::new(&mut representatives);
    (0..SHARDS).into_par_iter().for_each(|shard| {
        let mut table: hashbrown::HashTable<(u64, u32)> = hashbrown::HashTable::new();
        for batch in &batches {
            for entry in &batch[shard] {
                // Indexed batches and their shard buckets retain increasing
                // input rank. The first occurrence is already the minimum;
                // emit its representative now instead of looking it up again
                // in a second pass over every duplicate record.
                let representative = if let Some(previous) =
                    table.find(entry.hash, |&(hash, _)| hash == entry.hash)
                {
                    previous.1
                } else {
                    table.insert_unique(entry.hash, (entry.hash, entry.rank), |&(hash, _)| hash);
                    entry.rank
                };
                // SAFETY: each unique input rank belongs to exactly one shard.
                unsafe { writer.write(entry.rank as usize, representative) };
            }
        }
    });
    drop(batches);
    phase("pe-pdb-types-group");
    // The namespace is already encoded in every fingerprint and retained in
    // each parsed record. This temporary rank table only needs the value.
    let mut indices = vec![0u32; total];
    let mut counts = [0usize; 2];
    for (source, &start) in parsed.iter().zip(&starts) {
        for (rank, &index) in source.order.iter().enumerate() {
            let rank = start + rank;
            if representatives[rank] as usize != rank {
                continue;
            }
            let space = source.records[index].space;
            let count = &mut counts[usize::from(space == Space::Id)];
            let value = u32::try_from(*count)
                .ok()
                .and_then(|count| FIRST.checked_add(count))
                .context("PDB type index overflow")?;
            indices[rank] = value;
            *count += 1;
        }
    }
    let maps: Vec<Map> = parsed
        .par_iter()
        .zip(&starts)
        .map(|(source, &start)| {
            let mut records = vec![
                Index {
                    space: Space::Type,
                    value: 0
                };
                source.records.len()
            ];
            for (rank, &index) in source.order.iter().enumerate() {
                records[index] = Index {
                    space: source.records[index].space,
                    value: indices[representatives[start + rank] as usize],
                };
            }
            Map {
                records: records.into(),
                id_start: source.id_start,
            }
        })
        .collect();
    drop(indices);
    phase("pe-pdb-types-map");
    let built: Vec<Result<(Records, Records)>> = parsed
        .par_iter()
        .zip(&starts)
        .zip(&maps)
        .map(|((source, &start), map)| {
            let mut types = Records::default();
            let mut ids = Records::default();
            let mut bytes = Vec::new();
            for (rank, &index) in source.order.iter().enumerate() {
                if representatives[start + rank] as usize != start + rank {
                    continue;
                }
                let record = &source.records[index];
                remap_record(record, &source.references, map, &mut bytes)?;
                if record.space == Space::Type {
                    types.push(&bytes)?;
                } else {
                    ids.push(&bytes)?;
                }
            }
            Ok((types, ids))
        })
        .collect();
    drop(representatives);
    let (tpi, ipi): (Vec<_>, Vec<_>) = built
        .into_iter()
        .collect::<Result<Vec<_>>>()?
        .into_iter()
        .unzip();
    let (types, ids) = rayon::join(|| concatenate(tpi), || concatenate(ipi));
    let (types, ids) = (types?, ids?);
    phase("pe-pdb-types-remap");
    // Exact validation is essential: fingerprints are not evidence of equal
    // types. Compare every fully remapped input against its proposed canonical
    // payload. The source DAGs were checked above before any grouping occurred.
    let checks: Vec<Result<bool>> = parsed
        .par_iter()
        .zip(&maps)
        .map(|(source, map)| {
            for (index, record) in source.records.iter().enumerate() {
                let mapped = map.records[index];
                let table = if mapped.space == Space::Type {
                    &types
                } else {
                    &ids
                };
                let Some(expected) = table.get((mapped.value - FIRST) as usize) else {
                    return Ok(false);
                };
                if !matches_remapped(record, &source.references, map, expected)? {
                    return Ok(false);
                }
            }
            Ok(true)
        })
        .collect();
    for check in checks {
        if !check? {
            return Ok(None);
        }
    }
    phase("pe-pdb-types-check");
    Ok(Some(Merged { maps, types, ids }))
}

pub fn merge(
    modules: &[crate::TypeSource<'_>],
    output_dir: Option<&Path>,
    phase: &mut dyn FnMut(&str),
) -> Result<Option<Merged>> {
    let mut sources = Vec::new();
    let mut module_sources = Vec::with_capacity(modules.len());
    let mut servers: FxHashMap<PathBuf, usize> = FxHashMap::default();
    for module in modules {
        if module.types.is_empty() {
            module_sources.push(None);
            continue;
        }
        let source = if let Some(dependency) = Dependency::parse(module.types)? {
            let path = dependency.resolve(module.name, output_dir)?;
            if let Some(&index) = servers.get(&path) {
                let Source {
                    input: Input::Server(server),
                    ..
                } = &sources[index]
                else {
                    unreachable!()
                };
                dependency.validate(server.guid, server.age)?;
                index
            } else {
                let bytes = std::fs::read(&path)
                    .with_context(|| format!("reading type-server `{}`", path.display()))?;
                let server = Server::read(&bytes)
                    .with_context(|| format!("reading type-server `{}`", path.display()))?;
                dependency.validate(server.guid, server.age)?;
                let index = sources.len();
                sources.push(Source {
                    name: module.name,
                    input: Input::Server(server),
                });
                servers.insert(path, index);
                index
            }
        } else {
            let index = sources.len();
            sources.push(Source {
                name: module.name,
                input: Input::Embedded(module.types),
            });
            index
        };
        module_sources.push(Some(source));
    }
    let parsed: Vec<Result<Option<Parsed<'_>>>> = sources
        .par_iter()
        .map(|source| {
            parse(source).with_context(|| format!("{}: merging CodeView types", source.name))
        })
        .collect();
    let parsed: Vec<_> = parsed.into_iter().collect::<Result<_>>()?;
    let Some(parsed) = parsed.into_iter().collect::<Option<Vec<_>>>() else {
        return Ok(None);
    };
    phase("pe-pdb-types-parse");
    let Some(mut merged) = grouped(&parsed, false, phase)? else {
        return Ok(None);
    };
    merged.maps = module_sources
        .into_iter()
        .map(|source| source.map_or_else(Map::default, |index| merged.maps[index].clone()))
        .collect();
    Ok(Some(merged))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn direct_comparison_checks_references_payload_lengths_and_padding() {
        let map = Map {
            records: vec![
                Index {
                    space: Space::Type,
                    value: FIRST + 7,
                },
                Index {
                    space: Space::Id,
                    value: FIRST + 11,
                },
            ]
            .into(),
            id_start: None,
        };
        for (kind, payload) in [
            (
                0x1001u16,
                [FIRST.to_le_bytes().as_slice(), &[1, 0]].concat(),
            ),
            (
                0x1601,
                [
                    (FIRST + 1).to_le_bytes().as_slice(),
                    &FIRST.to_le_bytes(),
                    b"f\0",
                ]
                .concat(),
            ),
            (
                0x1605,
                [(FIRST + 1).to_le_bytes().as_slice(), b"name\0"].concat(),
            ),
        ] {
            let mut raw = ((payload.len() + 2) as u16).to_le_bytes().to_vec();
            raw.extend_from_slice(&kind.to_le_bytes());
            raw.extend_from_slice(&payload);
            let mut references = Vec::new();
            let record = parse_record(&raw, &mut references).unwrap();
            let mut expected = Vec::new();
            remap_record(&record, &references, &map, &mut expected).unwrap();
            assert!(matches_remapped(&record, &references, &map, &expected).unwrap());
            for i in 0..expected.len() {
                expected[i] ^= 1;
                assert!(!matches_remapped(&record, &references, &map, &expected).unwrap());
                expected[i] ^= 1;
            }
            for size in 0..expected.len() {
                assert!(!matches_remapped(&record, &references, &map, &expected[..size]).unwrap());
            }
        }
    }

    #[test]
    fn structural_hash_normalizes_implicit_and_explicit_record_padding() {
        let raw = [8, 0, 1, 16, 0x74, 0, 0, 0, 1, 0];
        let record = parse_record(&raw, &mut Vec::new()).unwrap();
        let mut padded = Vec::new();
        normalized(&record, &mut padded).unwrap();
        let inputs: Vec<_> = [&raw[..], &padded]
            .into_iter()
            .map(|bytes| [4u32.to_le_bytes().as_slice(), bytes].concat())
            .collect();
        let sources: Vec<_> = inputs
            .iter()
            .map(|bytes| Source {
                name: "padding.obj",
                input: Input::Embedded(bytes),
            })
            .collect();
        let parsed: Vec<_> = sources
            .iter()
            .map(|source| parse(source).unwrap().unwrap())
            .collect();
        assert_eq!(parsed[0].hashes, parsed[1].hashes);
        let merged = grouped(&parsed, false, &mut |_| {}).unwrap().unwrap();
        assert_eq!(merged.types.len(), 1);
    }

    #[test]
    fn exact_check_rejects_a_deliberate_structural_hash_collision() {
        let mut bytes = vec![4, 0, 0, 0];
        bytes.extend_from_slice(&[10, 0, 2, 16, 0x74, 0, 0, 0, 12, 0, 1, 0]);
        bytes.extend_from_slice(&[10, 0, 2, 16, 0x75, 0, 0, 0, 12, 0, 1, 0]);
        let source = Source {
            name: "collision.obj",
            input: Input::Embedded(&bytes),
        };
        let parsed = parse(&source).unwrap().unwrap();
        assert!(grouped(&[parsed], true, &mut |_| {}).unwrap().is_none());
    }
}
