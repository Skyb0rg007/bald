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
        key.bytes(b"wasm-partial-transform-v1");
        key.bytes(chunk.bytes);
        key.word(u64::from(debug));
        key.word(place);
        for (rel, width) in edits {
            key.word(u64::from(rel.kind));
            key.word(rel.offset as u64);
            key.word(u64::from(rel.index));
            key.word(rel.addend as u64);
            key.word(*width as u64);
            if rel.kind == 6 {
                key.word(u64::from(self.type_maps[oi][rel.index()]));
                continue;
            }
            let target = self.resolution.resolve(self.objects, (oi, rel.index()));
            let object = &self.objects[target.0];
            let symbol = &object.symbols[target.1];
            key.word(u64::from(symbol.kind));
            key.word(u64::from(symbol.flags));
            key.word(symbol.offset);
            key.bytes(symbol.name.as_bytes());
            key.optional(self.symbol_ids.get(&target).map(|&v| u64::from(v)));
            key.optional(self.values.get(&target).map(|&v| u64::from(v)));
            key.optional(self.got.get(&target).map(|&v| u64::from(v)));
            if symbol.kind == 1 && !symbol.undefined() && !symbol.absolute() && !symbol.common() {
                let segment = (target.0, symbol.index as usize);
                key.optional(self.segment_offsets.get(&segment).map(|&v| v as u64));
                key.optional(self.segment_addresses.get(&segment).copied());
            }
            if matches!(rel.kind, 8 | 22) {
                let value = symbol
                    .index
                    .checked_sub(object.imports.len() as u32)
                    .and_then(|ci| self.code_locations.get(&(target.0, ci as usize)))
                    .and_then(|location| location.address(rel.addend).ok());
                key.optional(value);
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
