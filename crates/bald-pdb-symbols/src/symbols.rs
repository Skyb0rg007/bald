use crate::{
    Module,
    types::{self, FIRST, Map, Space, u16_at, u32_at},
};
use anyhow::{Context, Result, ensure};
use bald_binary_read::endian::{ByteOrder, Le};
use bald_error::implementation::integer_context as int_context;
use bald_pdb_model::scope::{Nesting, ScopeEdge, scope_edge};
use rustc_hash::FxHashMap;

fn references(bytes: &mut [u8], map: &Map, at: usize, count: usize, space: Space) -> Result<()> {
    ensure!(
        at <= bytes.len() && count <= bytes.len().saturating_sub(at) / 4,
        "truncated CodeView symbol type references"
    );
    for n in 0..count {
        let at = at + n * 4;
        let value = map.remap(u32_at(bytes, at)?, space)?;
        Le::put_at::<u32>(bytes, at, value);
    }
    Ok(())
}

fn remap(bytes: &mut [u8], map: &Map, ids: &types::Records) -> Result<()> {
    use Space::{Id, Type};
    let kind = u16_at(bytes, 2)?;
    match kind {
        0x1146 | 0x1147 | 0x1156 => {
            references(bytes, map, 28, 1, Id)?;
            let id = u32_at(bytes, 28)?;
            if id >= FIRST {
                let record = ids
                    .get((id - FIRST) as usize)
                    .context("invalid procedure item ID")?;
                ensure!(
                    matches!(u16_at(record, 2)?, 0x1601 | 0x1602),
                    "procedure item is not LF_FUNC_ID/LF_MFUNC_ID"
                );
                Le::put_at::<u32>(bytes, 28, u32_at(record, 8)?);
            }
            Le::put_at::<u16>(
                bytes,
                2,
                match kind {
                    0x1146 => 0x110f,
                    0x1147 => 0x1110,
                    _ => 0x1155,
                },
            );
        }
        0x110f | 0x1110 | 0x1155 => references(bytes, map, 28, 1, Type)?,
        0x1106..=0x1109 | 0x110c | 0x110d | 0x1112 | 0x1113 | 0x112d | 0x113e | 0x1153 => {
            references(bytes, map, 4, 1, Type)?
        }
        0x114c | 0x1169 => references(bytes, map, 4, 1, Id)?,
        0x110b | 0x1111 => references(bytes, map, 8, 1, Type)?,
        // Clang 24 indirect register locations retain the pointee offset and
        // register while the declared variable type still needs remapping.
        0x1171 => {
            types::cstring_end(bytes, 18)?;
            references(bytes, map, 8, 1, Type)?;
        }
        0x1177 => {
            // Register/flags, two signed offsets, address range, and gaps.
            // Its address/section relocations were applied by the collector;
            // there are no type or item references in this record.
            ensure!(
                bytes.len() >= 24 && (bytes.len() - 24).is_multiple_of(4),
                "truncated indirect register definition range"
            );
        }
        0x1176 => {
            // S_STATICLOCAL associates a static variable with its enclosing
            // function: two SECREL32 offsets followed by two SECTION indices.
            // All twelve payload bytes are address relocations, not type IDs.
            ensure!(bytes.len() == 16, "invalid static-local association size");
        }
        0x1139 | 0x115e => references(bytes, map, 12, 1, Type)?,
        0x115a | 0x115b | 0x1168 => {
            let count = u32_at(bytes, 4)? as usize;
            references(bytes, map, 8, count, Id)?;
        }
        0x114d | 0x115d => references(bytes, map, 12, 1, Id)?,
        0x114f => Le::put_at::<u16>(bytes, 2, 0x0006),
        // Records containing only registers, addresses, strings or scope offsets.
        0x0006
        | 0x0007 // S_SKIP reserves uninterpreted symbol-table space.
        | 0x0001
        | 0x1012
        | 0x1019
        | 0x1101..=0x1105
        | 0x110e
        | 0x1116
        | 0x1124
        | 0x1125 | 0x1127 // PDB procedure references contain no type index.
        | 0x112c
        | 0x1136..=0x1138
        | 0x113a
        | 0x113c
        | 0x113d
        | 0x113f..=0x1145
        | 0x114e
        | 0x1159 => {}
        // S_SEPCODE: a scope of separated code, its addresses relocated.
        0x1132 => ensure!(bytes.len() >= 32, "truncated separated-code symbol"),
        // A kind with type references this writer does not know (S_POGODATA,
        // say) becomes an S_SKIP of the same size, as lld-link writes it.
        _ => Le::put_at::<u16>(bytes, 2, 0x0007),
    }
    Ok(())
}

pub fn reindex_records(bytes: &mut [u8], map: &Map, ids: &types::Records) -> Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        let len = usize::from(u16_at(bytes, at)?) + 2;
        ensure!(len >= 4, "invalid PDB symbol length");
        let record =
            bytes.get_mut(at..at.checked_add(len).context("symbol overflow")?).context("truncated PDB symbol")?;
        remap(record, map, ids)?;
        at += len;
    }
    Ok(())
}

/// Whether one of a module's symbol subsections starts with an S_OBJNAME,
/// which then names it in the PDB.
pub(crate) fn has_object_name(module: &Module<'_>) -> bool {
    module.codeview_symbols.iter().any(|chunk| chunk.get(2..4) == Some(&0x1101u16.to_le_bytes()[..]))
}

/// Append a module's symbols to its stream. Global data and file-scope
/// S_UDT/S_CONSTANT records go to `globals` instead: the global symbol stream carries them
/// once for the whole PDB, as LLD and MSVC do, rather than in every module
/// that includes the same headers.
pub fn append(
    out: &mut Vec<u8>,
    globals: &mut Vec<u8>,
    module: &Module<'_>,
    names: &FxHashMap<&str, u32>,
    map: &Map,
    ids: &types::Records,
) -> Result<()> {
    // A large module contains millions of small symbols. Reuse remapping
    // storage rather than allocating and freeing a buffer for each record.
    let mut bytes = Vec::new();
    let mut patches: Vec<_> = module.symbol_names.iter().collect();
    patches.sort_by_key(|(chunk, at, _)| (*chunk, *at));
    let mut patches = patches.into_iter().peekable();
    let own_name = has_object_name(module);
    for (chunk_index, chunk) in module.codeview_symbols.iter().enumerate() {
        let mut scopes: Vec<(usize, Nesting)> = Vec::new();
        let mut input_at = 0;
        for record in types::record_iter(chunk) {
            let record = record?;
            let original_kind = u16_at(record, 2)?;
            // Without its own leading object name the module has one the
            // writer supplied: drop any other.
            if original_kind == 0x1101 && !own_name {
                input_at += record.len();
                continue;
            }
            bytes.clear();
            bytes.extend_from_slice(record);
            remap(&mut bytes, map, ids)?;
            while patches.peek().is_some_and(|(chunk, at, _)| (*chunk, *at) < (chunk_index, input_at)) {
                patches.next();
            }
            while patches.peek().is_some_and(|(chunk, at, _)| *chunk == chunk_index && *at < input_at + record.len()) {
                let (_, offset, name) = patches.next().unwrap();
                let field = offset - input_at;
                u32_at(&bytes, field)?;
                let value =
                    if name.is_empty() { 0 } else { *names.get(name.as_str()).context("missing PDB symbol string")? };
                Le::put_at::<u32>(&mut bytes, field, value);
            }
            let kind = u16_at(&bytes, 2)?;
            let global_only = matches!(kind, 0x110d | 0x1113) || scopes.is_empty() && matches!(kind, 0x1107 | 0x1108);
            let here = out.len();
            match scope_edge(kind) {
                Some(ScopeEdge::Opens(nesting)) => {
                    u32_at(&bytes, 8)?;
                    Le::put_at::<u32>(&mut bytes, 4, u32::try_from(scopes.last().map_or(0, |&(at, _)| at))?);
                    Le::put_at::<u32>(&mut bytes, 8, 0);
                    if matches!(kind, 0x1102 | 0x110f | 0x1110 | 0x1155) {
                        u32_at(&bytes, 12)?;
                        Le::put_at::<u32>(&mut bytes, 12, 0);
                    }
                    scopes.push((here, nesting));
                }
                Some(ScopeEdge::Closes(nesting)) => {
                    let (start, opener) = scopes.pop().context("unbalanced CodeView symbol scope end")?;
                    ensure!(nesting == opener, "mismatched CodeView symbol scope end");
                    Le::put_at::<u32>(out, start + 8, u32::try_from(here)?);
                }
                None => {}
            }
            while !bytes.len().is_multiple_of(4) {
                bytes.push(0);
            }
            let size = u16::try_from(bytes.len() - 2).map_err(|e| int_context(e, "PDB symbol record is too large"))?;
            Le::put_at::<u16>(&mut bytes, 0, size);
            if global_only {
                globals.extend_from_slice(&bytes);
            } else {
                out.extend_from_slice(&bytes);
            }
            input_at += record.len();
        }
        ensure!(scopes.is_empty(), "unclosed CodeView symbol scope");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::Index;

    fn record(kind: u16, size: usize) -> Vec<u8> {
        let mut bytes = vec![0; size];
        Le::put_at::<u16>(&mut bytes, 0, (size - 2) as u16);
        Le::put_at::<u16>(&mut bytes, 2, kind);
        bytes
    }

    #[test]
    fn indirect_register_locations_preserve_offsets_ranges_and_gaps() {
        let map = Map::embedded(vec![Index { space: Space::Type, value: FIRST + 7 }]);
        let mut variable = record(0x1171, 24);
        Le::put_at::<u32>(&mut variable, 4, (-32i32) as u32);
        Le::put_at::<u32>(&mut variable, 8, FIRST);
        Le::put_at::<u32>(&mut variable, 12, 8);
        Le::put_at::<u16>(&mut variable, 16, 335); // RSP
        variable[18..24].copy_from_slice(b"value\0");
        let mut expected = variable.clone();
        Le::put_at::<u32>(&mut expected, 8, FIRST + 7);
        remap(&mut variable, &map, &types::Records::default()).unwrap();
        assert_eq!(variable, expected);
        let mut range = record(0x1177, 28);
        Le::put_at::<u16>(&mut range, 4, 335);
        Le::put_at::<u32>(&mut range, 8, (-32i32) as u32);
        Le::put_at::<u32>(&mut range, 12, 8);
        Le::put_at::<u32>(&mut range, 16, 0x2460);
        Le::put_at::<u16>(&mut range, 20, 3);
        Le::put_at::<u16>(&mut range, 22, 90);
        Le::put_at::<u16>(&mut range, 24, 5);
        Le::put_at::<u16>(&mut range, 26, 2);
        let expected = range.clone();
        remap(&mut range, &map, &types::Records::default()).unwrap();
        assert_eq!(range, expected);
        for size in [4, 20, 23, 25, 27] {
            assert!(remap(&mut record(0x1177, size), &map, &types::Records::default()).is_err());
        }
    }

    #[test]
    fn static_local_associations_preserve_both_relocated_addresses() {
        let mut association = record(0x1176, 16);
        Le::put_at::<u32>(&mut association, 4, 0x102030);
        Le::put_at::<u32>(&mut association, 8, 0x405060);
        Le::put_at::<u16>(&mut association, 12, 2);
        Le::put_at::<u16>(&mut association, 14, 1);
        let expected = association.clone();
        remap(&mut association, &Map::default(), &types::Records::default()).unwrap();
        assert_eq!(association, expected);
        for size in [4, 12, 15, 17, 20] {
            assert!(remap(&mut record(0x1176, size), &Map::default(), &types::Records::default()).is_err());
        }
    }

    #[test]
    fn procedure_and_hotpatch_ids_use_the_merged_item_stream() {
        let map = Map::embedded(vec![Index { space: Space::Id, value: FIRST + 1 }]);
        let mut id = record(0x1601, 16);
        Le::put_at::<u32>(&mut id, 8, FIRST + 42);
        let mut ids = types::Records::default();
        ids.push(&record(0x1605, 12)).unwrap();
        ids.push(&id).unwrap();
        let mut proc = record(0x1147, 44);
        Le::put_at::<u32>(&mut proc, 28, FIRST);
        remap(&mut proc, &map, &ids).unwrap();
        assert_eq!(u16_at(&proc, 2).unwrap(), 0x1110);
        assert_eq!(u32_at(&proc, 28).unwrap(), FIRST + 42);
        let mut hotpatch = record(0x1169, 12);
        Le::put_at::<u32>(&mut hotpatch, 4, FIRST);
        remap(&mut hotpatch, &map, &ids).unwrap();
        assert_eq!(u32_at(&hotpatch, 4).unwrap(), FIRST + 1);
    }

    #[test]
    fn rejects_missing_wrong_namespace_and_truncated_symbol_types() {
        let mut local = record(0x113e, 12);
        Le::put_at::<u32>(&mut local, 4, FIRST);
        assert!(remap(&mut local, &Map::default(), &types::Records::default()).is_err());
        let map = Map::embedded(vec![Index { space: Space::Id, value: FIRST }]);
        assert!(remap(&mut local, &map, &types::Records::default()).is_err());
        assert!(remap(&mut record(0x1110, 12), &Map::default(), &types::Records::default()).is_err());
        // An unknown kind (here S_POGODATA) is skipped, as lld-link skips it.
        let mut pogo = record(0x115c, 16);
        Le::put_at::<u32>(&mut pogo, 4, FIRST);
        remap(&mut pogo, &Map::default(), &types::Records::default()).unwrap();
        assert_eq!(u16_at(&pogo, 2).unwrap(), 0x0007);
        assert_eq!(u32_at(&pogo, 4).unwrap(), FIRST);
    }

    #[test]
    fn rebuilds_nested_scope_offsets_and_rejects_unbalanced_scopes() {
        let mut input = record(0x1101, 12); // the object's own name, kept
        input.extend(record(0x1110, 44)); // procedure
        input.extend(record(0x1103, 24)); // block
        input.extend(record(0x0006, 4));
        input.extend(record(0x0006, 4));
        let mut module = Module { name: "scope.obj".into(), codeview_symbols: vec![input], ..Module::default() };
        let mut output = vec![0; 32]; // existing signature and symbol records
        append(
            &mut output,
            &mut Vec::new(),
            &module,
            &FxHashMap::default(),
            &Map::default(),
            &types::Records::default(),
        )
        .unwrap();
        assert_eq!(&output[32..44], &record(0x1101, 12)[..]);
        assert_eq!(u32_at(&output, 44 + 4).unwrap(), 0);
        assert_eq!(u32_at(&output, 44 + 8).unwrap(), 116);
        assert_eq!(u32_at(&output, 88 + 4).unwrap(), 44);
        assert_eq!(u32_at(&output, 88 + 8).unwrap(), 112);
        // S_SEPCODE opens a scope of its own, as in MSVC's objects.
        let mut separated = record(0x1110, 44);
        separated.extend(record(0x1132, 32));
        separated.extend(record(0x0006, 4));
        separated.extend(record(0x0006, 4));
        module.codeview_symbols.push(separated);
        let mut output = Vec::new();
        append(
            &mut output,
            &mut Vec::new(),
            &module,
            &FxHashMap::default(),
            &Map::default(),
            &types::Records::default(),
        )
        .unwrap();
        let at = 12 + 44 + 24 + 8;
        assert_eq!(u32_at(&output, at + 8).unwrap() as usize, at + 80);
        assert_eq!(u32_at(&output, at + 44 + 4).unwrap() as usize, at);
        assert_eq!(u32_at(&output, at + 44 + 8).unwrap() as usize, at + 76);
        module.codeview_symbols.pop();
        module.codeview_symbols[0].truncate(12 + 44 + 24);
        assert!(
            append(
                &mut vec![],
                &mut vec![],
                &module,
                &FxHashMap::default(),
                &Map::default(),
                &types::Records::default()
            )
            .is_err()
        );
        module.codeview_symbols[0] = record(0x0006, 4);
        assert!(
            append(
                &mut vec![],
                &mut vec![],
                &module,
                &FxHashMap::default(),
                &Map::default(),
                &types::Records::default()
            )
            .is_err()
        );
    }
}
