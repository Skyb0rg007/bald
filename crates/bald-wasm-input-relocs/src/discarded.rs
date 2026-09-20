//! Prove ordinary stripped DWARF relocation lists without retaining records.
//! Any unsupported shape keeps the complete decoder and its error precedence.
mod reader;
use super::{Chunk, Object, Symbol};
use bald_wasm_binary::binary::Reader;

fn ordinary_list(bytes: &[u8], chunk: &Chunk<'_>, symbols: &[Symbol<'_>]) -> Option<u8> {
    let mut reader = reader::Reader::new(bytes);
    let count = reader.u32()?;
    let mut flags = 0;
    // Only indices already checked against this immutable symbol table can
    // hit. Each accepted relocation kind has a distinct expected-kind slot.
    // ULEB32 indices cannot equal the sentinel, including on a 32-bit host.
    let mut approved = [u64::MAX; 4];
    let mut previous_end = chunk.start as usize;
    let limit = previous_end.checked_add(chunk.bytes.len())?;
    for _ in 0..count {
        // These fixed-width relocations cover ordinary LLVM DWARF addresses
        // and offsets, plus fixed-width global indices. LEB fields, wide
        // addends and other kinds keep the full decoder. Kind 13 has no addend.
        let kind = reader.byte()?;
        let expected = match kind {
            5 => 1,
            8 => 0,
            9 => 3,
            13 => 2,
            _ => return None,
        };
        let offset = reader.u32()? as usize;
        let index = reader.u32()? as usize;
        if kind != 13 {
            reader.s32()?;
        } else {
            flags |= 0x80;
        }
        if approved[expected as usize] != index as u64 {
            let symbol_kind = symbols.get(index)?.kind;
            if !(symbol_kind == expected || (kind == 13 && matches!(symbol_kind, 0 | 1))) {
                return None;
            }
            approved[expected as usize] = index as u64;
        }
        if offset < previous_end {
            return None;
        }
        previous_end = offset.checked_add(4)?;
        if previous_end > limit {
            return None;
        }
    }
    reader.finish()?;
    Some(flags)
}

pub(super) fn filter(object: &mut Object<'_>, sections: usize, lists: &mut Vec<&[u8]>) {
    if !object
        .custom
        .iter()
        .any(|custom| custom.name.starts_with(".debug_"))
    {
        return;
    }
    let mut counts = vec![0u8; sections];
    for bytes in lists.iter() {
        if let Ok(target) = Reader::new(bytes).u32()
            && let Some(count) = counts.get_mut(target as usize)
        {
            *count = count.saturating_add(1);
        }
    }
    let mut custom = vec![None; sections];
    for (index, section) in object.custom.iter().enumerate() {
        if section.name.starts_with(".debug_") && counts[section.section] == 1 {
            custom[section.section] = Some(index);
        }
    }
    lists.retain(|bytes| {
        let mut reader = Reader::new(bytes);
        let Ok(target) = reader.u32() else {
            return true;
        };
        let Some(&Some(index)) = custom.get(target as usize) else {
            return true;
        };
        // A unique target and monotonic nonoverlapping fields prove that no
        // later list can introduce an overlap with the records being omitted.
        let chunk = &mut object.custom[index].chunk;
        if let Some(flags) = ordinary_list(&bytes[reader.pos..], chunk, &object.symbols) {
            chunk.alignment_and_flags |= flags;
            false
        } else {
            true
        }
    });
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_wasm_binary::binary::{sint, uint};

    #[test]
    fn cached_indices_still_check_kind_bounds_and_layout() {
        let symbols: Vec<_> = (0..4)
            .map(|kind| Symbol {
                kind,
                flags: 0,
                index: 0,
                offset: 0,
                size: 0,
                alignment: 0,
                name: "symbol",
            })
            .collect();
        let bytes = [0; 128];
        let chunk = Chunk {
            bytes: &bytes,
            start: 0,
            alignment_and_flags: 0,
            retain: false,
            relocs: 0..0,
            discarded: false,
            tls: false,
        };
        let encode = |entries: &[(u8, u32, u32)]| {
            let mut bytes = Vec::new();
            uint(&mut bytes, entries.len() as u32);
            for &(kind, index, offset) in entries {
                bytes.push(kind);
                uint(&mut bytes, offset);
                uint(&mut bytes, index);
                if kind != 13 {
                    sint(&mut bytes, -17);
                }
            }
            bytes
        };
        let entries = [
            (8, 0, 0),
            (9, 3, 4),
            (8, 0, 8),
            (9, 3, 12),
            (5, 1, 16),
            (13, 0, 20),
            (13, 1, 24),
            (13, 2, 28),
            (13, 2, 32),
            (5, 1, 36),
        ];
        let encoded = encode(&entries);
        assert_eq!(ordinary_list(&encoded, &chunk, &symbols), Some(0x80));
        for end in 0..encoded.len() {
            assert_eq!(ordinary_list(&encoded[..end], &chunk, &symbols), None);
        }
        for (kind, wrong_index) in [(8, 1), (9, 0), (5, 0), (13, 3), (8, 4), (9, u32::MAX)] {
            let mut changed = entries.to_vec();
            changed.push((kind, wrong_index, 40));
            assert_eq!(ordinary_list(&encode(&changed), &chunk, &symbols), None);
        }
        for offset in [35, 126, u32::MAX] {
            let mut changed = entries.to_vec();
            changed.push((5, 1, offset));
            assert_eq!(ordinary_list(&encode(&changed), &chunk, &symbols), None);
        }
        let mut trailing = encoded.clone();
        trailing.push(0);
        assert_eq!(ordinary_list(&trailing, &chunk, &symbols), None);
        let mut wrong_symbols = symbols.clone();
        wrong_symbols[0].kind = 1;
        assert_eq!(ordinary_list(&encoded, &chunk, &wrong_symbols), None);
    }
}
