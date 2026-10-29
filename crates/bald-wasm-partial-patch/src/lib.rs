mod reuse;

use anyhow::{Context, Result, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_compress::compress::Location;
use bald_wasm_object::object::{Chunk, Object, Reloc};
use bald_wasm_partial_types::Resolution;
use bald_wasm_values::values::{IndexedValues, TableIndices};
use hashbrown::HashMap;

pub struct Patcher<'view, 'a> {
    pub replan: Option<&'view bald_relink_reuse::Session>,
    pub objects: &'view [Object<'a>],
    pub resolution: &'view Resolution<'a>,
    pub symbol_ids: &'view IndexedValues<u32>,
    pub type_maps: &'view [Vec<u32>],
    pub got: &'view HashMap<Ref, u32>,
    pub values: &'view IndexedValues<u32>,
    pub table_indices: &'view TableIndices<'a>,
    pub code_starts: &'view HashMap<Ref, u64>,
    pub code_locations: &'view HashMap<Ref, Location>,
    /// Each live input data segment's address in the output memory, and
    /// its offset within its output segment.
    pub segment_addresses: &'view IndexedValues<u64>,
    pub segment_offsets: &'view IndexedValues<usize>,
    pub section_offsets: &'view HashMap<Ref, u64>,
}
impl Patcher<'_, '_> {
    pub fn patch(
        &self,
        oi: usize,
        chunk: &Chunk<'_>,
        global: Option<usize>,
        debug: bool,
        place: u64,
    ) -> Result<(Vec<u8>, Vec<Reloc>)> {
        let Self {
            objects,
            resolution,
            symbol_ids,
            type_maps,
            got,
            values,
            code_locations,
            ..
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
            let references = &objects[oi].global_refs[gi];
            if references.len() >= 32
                && references.is_sorted_by_key(|r| r.start)
                && edits.is_sorted_by_key(|(r, _)| r.offset)
            {
                ordered_global_edits(&objects[oi], gi, &mut edits)?;
            } else {
                for reference in references {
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
        }
        edits.sort_by_key(|(r, _)| r.offset);
        let key = self
            .replan
            .map(|_| self.reuse_key(oi, chunk, debug, place, &edits));
        if let Some((session, key)) = self.replan.zip(key)
            && let Some(payload) = session.probe(key)
            && let Some(result) = reuse::decode(&payload)
        {
            session.accept(key, payload, !edits.is_empty());
            return Ok(result);
        }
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
                6 => Some(u64::from(type_maps[oi][rel.index()])),
                9 => {
                    let target = r.unwrap();
                    let section = objects[target.0].symbols[target.1].index as usize;
                    rel.addend += *self
                        .section_offsets
                        .get(&(target.0, section))
                        .context("missing partial section offset")?
                        as i64;
                    Some(u64::from(rel.addend as u32))
                }
                8 | 22 => {
                    let target = r.unwrap();
                    let object = &objects[target.0];
                    let symbol = &object.symbols[target.1];
                    let value = if symbol.undefined() {
                        0
                    } else {
                        let code = (target.0, symbol.index as usize - object.imports.len());
                        let location = code_locations
                            .get(&code)
                            .context("missing partial function location")?;
                        self.code_starts
                            .get(&code)
                            .copied()
                            .unwrap_or(0)
                            .wrapping_add_signed(if rel.addend < 0 {
                                rel.addend
                            } else {
                                location.address(rel.addend)? as i64
                            })
                    };
                    Some(if rel.kind == 8 {
                        value & u64::from(u32::MAX)
                    } else {
                        value
                    })
                }
                1 | 2 | 12 | 18 | 19 | 24 => {
                    let function = values
                        .get(&r.unwrap())
                        .context("missing function relocation value")?;
                    Some(
                        self.table_indices
                            .get(u64::from(*function))
                            .context("missing function table index")?
                            .wrapping_add_signed(rel.addend),
                    )
                }
                7 | 13 => Some(u64::from(
                    *got.get(&r.unwrap())
                        .or_else(|| values.get(&r.unwrap()))
                        .context("missing global relocation value")?,
                )),
                0 | 10 | 20 | 26 => Some(u64::from(
                    *values
                        .get(&r.unwrap())
                        .context("missing index relocation value")?,
                )),
                3 | 4 | 5 | 11 | 14 | 15 | 16 | 17 | 21 | 23 | 25 | 27 => {
                    Some(self.address(r.unwrap(), &rel, place + old_offset as u64)?)
                }
                _ => None,
            };
            if let Some(value) = value {
                let start = bytes.len();
                bytes.resize(start + rel.width(), 0);
                rel.write_value(&mut bytes[start..], value)?;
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
            } else {
                rel.index = type_maps[oi][rel.index()];
            }
            relocs.push(rel);
        }
        bytes.extend_from_slice(&chunk.bytes[previous..]);
        if let Some((session, key)) = self.replan.zip(key) {
            session.record(key, &reuse::encode(&bytes, &relocs));
        }
        Ok((bytes, relocs))
    }

    /// The memory address that wasm-ld writes in -r output, where the data
    /// segments have addresses too: a defined symbol's address plus the
    /// addend (TLS relocations take the offset within the TLS segment, and
    /// R_WASM_MEMORY_ADDR_LOCREL_I32/I64 the distance from `place`), and zero
    /// for an undefined or common symbol. Relinking recomputes these values;
    /// tools that read the object, like llvm-nm and llvm-dwarfdump, show them.
    fn address(&self, target: Ref, rel: &Reloc, place: u64) -> Result<u64> {
        let symbol = &self.objects[target.0].symbols[target.1];
        let segment = (target.0, symbol.index as usize);
        let value = if symbol.undefined() || symbol.common() {
            // A common symbol stays one, with no address until a final link.
            return Ok(0);
        } else if symbol.absolute() {
            symbol.offset
        } else if matches!(rel.kind, 21 | 25) {
            *self
                .segment_offsets
                .get(&segment)
                .context("TLS relocation against a discarded segment")? as u64
                + symbol.offset
        } else {
            *self
                .segment_addresses
                .get(&segment)
                .context("memory relocation against a discarded segment")?
                + symbol.offset
        };
        let mut value = value.wrapping_add_signed(rel.addend);
        if matches!(rel.kind, 23 | 27) {
            value = value.wrapping_sub(place);
        }
        Ok(if rel.width() <= 5 {
            value & u64::from(u32::MAX)
        } else {
            value
        })
    }
}

#[cfg(test)]
mod tests;

// Sorted references can only repeat the previous reference's start. Search the
// immutable original edit prefix once; appended synthetic edits need no search.
#[inline(never)]
fn ordered_global_edits(
    object: &Object<'_>,
    global: usize,
    edits: &mut Vec<(Reloc, usize)>,
) -> Result<()> {
    let original = edits.len();
    let mut cursor = 0;
    let mut previous = None;
    for reference in &object.global_refs[global] {
        if previous == Some(reference.start) {
            continue;
        }
        previous = Some(reference.start);
        while cursor < original && edits[cursor].0.offset < reference.start {
            cursor += 1;
        }
        if cursor < original && edits[cursor].0.offset == reference.start {
            continue;
        }
        let index = if reference.kind == 6 {
            reference.index as usize
        } else {
            object.initializer_symbol(reference)?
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
    Ok(())
}

#[cfg(test)]
mod global_edits_tests;
