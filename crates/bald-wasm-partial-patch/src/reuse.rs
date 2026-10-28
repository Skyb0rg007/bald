//! A partial transform includes both body bytes and rewritten relocation
//! metadata. Index/binding changes invalidate only dependent entries.
use super::Patcher;
use bald_relink_reuse::Key;
use bald_wasm_object::object::{Chunk, Reloc};
impl Patcher<'_, '_> {
    pub(super) fn reuse_key(
        &self,
        oi: usize,
        chunk: &Chunk<'_>,
        debug: bool,
        place: u64,
        edits: &[(Reloc, usize)],
    ) -> [u8; 16] {
        let mut key = Key::default();
        key.bytes(b"wasm-partial-transform-v4");
        key.bytes(chunk.bytes);
        key.word(u64::from(debug));
        for (rel, width) in edits {
            key.word(u64::from(rel.kind));
            key.word(rel.offset as u64);
            key.word(rel.addend as u64);
            key.word(*width as u64);
            if rel.kind == 6 {
                // Both the encoded field and retained relocation index use
                // the mapped type, not its physical input-table coordinate.
                key.word(u64::from(self.type_maps[oi][rel.index()]));
                continue;
            }
            let target = self.resolution.resolve(self.objects, (oi, rel.index()));
            let id = self.symbol_ids.get(&target).copied();
            key.optional(id.map(u64::from));
            if id.is_none() {
                // Debug fields become zero with no retained relocation. Live
                // fields fail; failed transformations are never recorded.
                continue;
            }
            match rel.kind {
                9 => {
                    let section = self.objects[target.0].symbols[target.1].index as usize;
                    key.optional(self.section_offsets.get(&(target.0, section)).copied());
                }
                7 | 13 => key.optional(
                    self.got
                        .get(&target)
                        .or_else(|| self.values.get(&target))
                        .copied()
                        .map(u64::from),
                ),
                1 | 2 | 12 | 18 | 19 | 24 => {
                    key.optional(
                        self.values
                            .get(&target)
                            .and_then(|&value| self.table_indices.get(u64::from(value)))
                            .copied(),
                    );
                }
                0 | 10 | 20 | 26 => key.optional(self.values.get(&target).copied().map(u64::from)),
                3 | 4 | 5 | 11 | 14 | 15 | 16 | 17 | 21 | 23 | 25 | 27 => {
                    let symbol = &self.objects[target.0].symbols[target.1];
                    let zero = symbol.undefined() || symbol.common();
                    key.word(u64::from(zero));
                    if !zero {
                        let base = if symbol.absolute() {
                            Some(0)
                        } else {
                            let segment = (target.0, symbol.index as usize);
                            if matches!(rel.kind, 21 | 25) {
                                self.segment_offsets.get(&segment).map(|&v| v as u64)
                            } else {
                                self.segment_addresses.get(&segment).copied()
                            }
                        };
                        key.word(u64::from(base.is_some()));
                        if let Some(base) = base {
                            // Prove the consumed address, not its independent
                            // segment/symbol coordinates. Retain the carry so
                            // a previous success cannot hide addition overflow.
                            let address = u128::from(base) + u128::from(symbol.offset);
                            let value = if matches!(rel.kind, 23 | 27) {
                                (address as u64).wrapping_sub(place)
                            } else {
                                address as u64
                            };
                            key.word(value);
                            key.word((address >> 64) as u64);
                        }
                    }
                }
                8 | 22 => {
                    let symbol = &self.objects[target.0].symbols[target.1];
                    key.word(u64::from(symbol.undefined()));
                    if symbol.undefined() {
                        continue;
                    }
                    let object = &self.objects[target.0];
                    let location = object.symbols[target.1]
                        .index
                        .checked_sub(object.imports.len() as u32)
                        .and_then(|ci| self.code_locations.get(&(target.0, ci as usize)));
                    // Missing code leaves the addend unchanged. Present code
                    // with an invalid address must still produce an error.
                    key.word(u64::from(location.is_some()));
                    if let Some(location) = location {
                        key.word(
                            self.code_starts
                                .get(&(
                                    target.0,
                                    (symbol.index as usize).saturating_sub(object.imports.len()),
                                ))
                                .copied()
                                .unwrap_or(0),
                        );
                        key.optional(if rel.addend < 0 {
                            Some(rel.addend as u64)
                        } else {
                            location.address(rel.addend).ok()
                        });
                    }
                }
                // Remaining partial forms preserve the original field; only
                // the output symbol index in their relocation record changes.
                _ => {}
            }
        }
        key.finish()
    }
}
pub(super) fn encode(body: &[u8], relocs: &[Reloc]) -> Vec<u8> {
    let mut bytes = (body.len() as u64).to_le_bytes().to_vec();
    bytes.extend_from_slice(body);
    bytes.extend_from_slice(&(relocs.len() as u64).to_le_bytes());
    for r in relocs {
        bytes.push(r.kind);
        bytes.extend_from_slice(&(r.offset as u64).to_le_bytes());
        bytes.extend_from_slice(&r.index.to_le_bytes());
        bytes.extend_from_slice(&r.addend.to_le_bytes());
    }
    bytes
}
pub(super) fn decode(bytes: &[u8]) -> Option<(Vec<u8>, Vec<Reloc>)> {
    let len = usize::try_from(u64::from_le_bytes(bytes.get(..8)?.try_into().ok()?)).ok()?;
    let end = 8usize.checked_add(len)?;
    let body = bytes.get(8..end)?.to_vec();
    let count = usize::try_from(u64::from_le_bytes(
        bytes.get(end..end.checked_add(8)?)?.try_into().ok()?,
    ))
    .ok()?;
    let records = bytes.get(end + 8..)?;
    if records.len() / 21 != count || records.len() % 21 != 0 {
        return None;
    }
    let mut relocs = Vec::new();
    for row in records.as_chunks::<21>().0 {
        let kind = row[0];
        let offset = usize::try_from(u64::from_le_bytes(row[1..9].try_into().ok()?)).ok()?;
        if kind > 27 || offset.checked_add(Reloc::width_for(kind))? > body.len() {
            return None;
        }
        relocs.push(Reloc {
            kind,
            offset,
            index: u32::from_le_bytes(row[9..13].try_into().ok()?),
            addend: i64::from_le_bytes(row[13..21].try_into().ok()?),
        });
    }
    Some((body, relocs))
}
