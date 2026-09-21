use anyhow::{Context, Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_compress::compress::Location;
use bald_wasm_object::object::{Chunk, Object, Reloc};
use bald_wasm_partial_types::Resolution;
use bald_wasm_values::values::IndexedValues;
use hashbrown::HashMap;

pub struct Patcher<'view, 'a> {
    pub objects: &'view [Object<'a>],
    pub resolution: &'view Resolution<'a>,
    pub symbol_ids: &'view IndexedValues<u32>,
    pub type_maps: &'view [Vec<u32>],
    pub got: &'view HashMap<Ref, u32>,
    pub values: &'view IndexedValues<u32>,
    pub code_locations: &'view HashMap<Ref, Location>,
}
impl Patcher<'_, '_> {
    pub fn patch(
        &self,
        oi: usize,
        chunk: &Chunk<'_>,
        global: Option<usize>,
        debug: bool,
    ) -> Result<(Vec<u8>, Vec<Reloc>)> {
        let Self {
            objects,
            resolution,
            symbol_ids,
            type_maps,
            got,
            values,
            code_locations,
        } = *self;
        let resolve = |r| resolution.resolve(objects, r);
        let mut edits: Vec<(Reloc, usize)> = objects[oi]
            .relocs(chunk)
            .iter()
            .map(|r| {
                let width = r.width();
                (r, width)
            })
            .collect();
        if let Some(gi) = global {
            for reference in &objects[oi].global_refs[gi] {
                if edits.iter().any(|(r, _)| r.offset == reference.start) {
                    continue;
                }
                let index = if reference.kind == 6 {
                    reference.index as usize
                } else {
                    objects[oi].initializer_symbol(reference)?
                };
                edits.push((
                    Reloc {
                        kind: match reference.kind {
                            0 => 0,
                            6 => 6,
                            _ => 7,
                        },
                        offset: reference.start,
                        index: index.try_into()?,
                        addend: 0,
                    },
                    reference.end - reference.start,
                ));
            }
        }
        edits.sort_by_key(|(r, _)| r.offset);
        let mut bytes = vec![];
        let mut relocs = vec![];
        let mut previous = 0;
        for (mut rel, old_width) in edits {
            bytes.extend_from_slice(&chunk.bytes[previous..rel.offset]);
            let old_offset = rel.offset;
            rel.offset = bytes.len();
            let r = if rel.kind == 6 {
                None
            } else {
                Some(resolve((oi, rel.index())))
            };
            if r.is_some_and(|target| !symbol_ids.contains_key(&target)) {
                ensure!(debug, "live relocation targets a discarded symbol");
                let start = bytes.len();
                bytes.resize(start + rel.width(), 0);
                rel.write_value(&mut bytes[start..], 0)?;
                previous = old_offset + old_width;
                continue;
            }
            let value = match rel.kind {
                6 => Some(type_maps[oi][rel.index()]),
                7 | 13 => Some(
                    *got.get(&r.unwrap())
                        .or_else(|| values.get(&r.unwrap()))
                        .context("missing global relocation value")?,
                ),
                0 | 10 | 20 | 26 => Some(
                    *values
                        .get(&r.unwrap())
                        .context("missing index relocation value")?,
                ),
                _ => None,
            };
            if let Some(value) = value {
                let start = bytes.len();
                bytes.resize(start + rel.width(), 0);
                rel.write_value(&mut bytes[start..], u64::from(value))?;
            } else {
                bytes.extend_from_slice(&chunk.bytes[old_offset..old_offset + old_width]);
            }
            previous = old_offset + old_width;
            if let Some(r) = r {
                if matches!(rel.kind, 8 | 22) {
                    let object = &objects[r.0];
                    if let Some(ci) = object.symbols[r.1]
                        .index
                        .checked_sub(object.imports.len() as u32)
                        && let Some(location) = code_locations.get(&(r.0, ci as usize))
                    {
                        // Keep the addend relative to the relocated function.
                        // Negative addends precede the function and do not move.
                        if rel.addend >= 0 {
                            rel.addend = location.address(rel.addend)?.try_into()?;
                        }
                    }
                }
                rel.index = symbol_ids[&r];
                relocs.push(rel);
            } else {
                rel.index = type_maps[oi][rel.index()];
                relocs.push(rel);
            }
        }
        bytes.extend_from_slice(&chunk.bytes[previous..]);
        Ok((bytes, relocs))
    }
}
