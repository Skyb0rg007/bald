//! Repair all PDB type references after one module acquires new local types.
//! Keep a fixed baseline permutation so later edits can remove those additions.
use super::{
    BTreeMap, Context, FIRST, History, Index, Map, Result, Space, State, ensure, position,
    serialize_state, state, types, u16_at, u32_at,
};
use rayon::prelude::*;

pub struct Reindex {
    map: Map,
    predecessor: Map,
    owner: usize,
    total: [usize; 2],
}
impl Reindex {
    pub(super) fn update_state(&self, s: &mut State<'_>) -> Result<()> {
        let records = s
            .map
            .records
            .iter()
            .map(|i| {
                Ok(Index {
                    space: i.space,
                    value: self.map.remap(i.value, i.space)?,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        s.map = Map::embedded(records);
        s.owned.fill(false);
        s.before = [0; 2];
        s.after = self.total;
        s.total = self.total;
        s.can_change_types = false;
        s.history = None;
        Ok(())
    }
}
pub fn rewrite_state(bytes: &[u8], reindex: &Reindex) -> Option<Vec<u8>> {
    let mut s = state(bytes)?;
    reindex.update_state(&mut s).ok()?;
    Some(serialize_state(s.types, &s))
}

pub(super) fn rebuild(
    raw: &[u8],
    s: &mut State<'_>,
    current: &[types::Records; 2],
    owner: usize,
    phase: &mut dyn FnMut(&str),
) -> Result<([types::Records; 2], Reindex)> {
    let counts = [current[0].len(), current[1].len()];
    ensure!(
        s.total == counts && s.can_change_types,
        "stale type allocation proof"
    );
    let base_bytes = s
        .history
        .as_ref()
        .map(|h| h.base.clone())
        .unwrap_or_else(|| serialize_state(s.types, s));
    let base = state(&base_bytes).context("invalid baseline type state")?;
    ensure!(
        base.history.is_none() && base.can_change_types,
        "nested or retired type baseline"
    );
    let previous = if let Some(h) = &s.history {
        h.mapping.clone()
    } else {
        [
            (0..counts[0]).map(|i| FIRST + i as u32).collect(),
            (0..counts[1]).map(|i| FIRST + i as u32).collect(),
        ]
    };
    ensure!(
        [previous[0].len(), previous[1].len()] == base.total,
        "baseline type count changed"
    );
    let current_map = Map::embedded(
        base.map
            .records
            .iter()
            .map(|i| {
                let (space, ordinal) = position(i);
                let value = *previous[space]
                    .get(ordinal)
                    .context("baseline map out of range")?;
                Ok(Index {
                    value,
                    space: i.space,
                })
            })
            .collect::<Result<Vec<_>>>()?,
    );
    for record in types::stable_graph_records(base.types, base.types, &current_map)? {
        let (space, ordinal) = position(&record.index);
        ensure!(
            current[space].get(ordinal) == Some(record.old.as_slice()),
            "baseline type payload changed"
        );
    }
    phase("pe-patch-type-baseline");
    let replay = bald_codeview_reindex::replay(
        raw,
        base.types,
        &base.map,
        current,
        &previous,
        base.before,
        base.after,
    )?;
    phase("pe-patch-type-replay");
    let total = [replay.records[0].len(), replay.records[1].len()];
    let mut dense = [vec![u32::MAX; counts[0]], vec![u32::MAX; counts[1]]];
    for space in 0..2 {
        for (&old, &new) in previous[space].iter().zip(&replay.mapping[space]) {
            dense[space][(old - FIRST) as usize] = new;
        }
    }
    let mut indices = Vec::with_capacity(counts[0] + counts[1]);
    for (space, values) in dense.into_iter().enumerate() {
        indices.extend(values.into_iter().map(|value| Index {
            value,
            space: if space == 0 { Space::Type } else { Space::Id },
        }));
    }
    let predecessor = Map {
        records: indices
            .iter()
            .map(|i| Index {
                value: if i.value == u32::MAX { 0 } else { i.value },
                ..*i
            })
            .collect(),
        id_start: Some(counts[0]),
    };
    let map = Map {
        records: indices.into(),
        id_start: Some(counts[0]),
    };
    // History edits always replay the baseline, never use the payload-only path.
    s.owned = vec![false; replay.local.records.len()];
    s.map = replay.local;
    s.before = base.before;
    s.after = replay.after;
    s.total = total;
    s.history = Some(History {
        base: base_bytes,
        mapping: replay.mapping,
    });
    Ok((
        replay.records,
        Reindex {
            map,
            predecessor,
            owner,
            total,
        },
    ))
}

fn inlinees(bytes: &mut [u8], map: &Map) -> Result<()> {
    let mut at = 0;
    while at < bytes.len() {
        let kind = u32_at(bytes, at)?;
        let size = u32_at(bytes, at + 4)? as usize;
        let end = at
            .checked_add(8)
            .and_then(|n| n.checked_add(size))
            .context("C13 overflow")?;
        let data = bytes
            .get_mut(at + 8..end)
            .context("truncated C13 subsection")?;
        if kind == 0xf6 {
            let signature = u32_at(data, 0)?;
            ensure!(signature <= 1, "unsupported inlinee signature");
            let mut entry = 4;
            while entry < data.len() {
                ensure!(data.len() - entry >= 12, "truncated inlinee entry");
                let value = map.remap(u32_at(data, entry)?, Space::Id)?;
                crate::put32(data, entry, value);
                entry += 12;
                if signature == 1 {
                    let count = u32_at(data, entry)? as usize;
                    entry = count
                        .checked_mul(4)
                        .and_then(|n| n.checked_add(4))
                        .and_then(|n| entry.checked_add(n))
                        .context("inlinee file overflow")?;
                    ensure!(entry <= data.len(), "truncated inlinee files");
                }
            }
        } else {
            ensure!(
                matches!(kind, 0xf2 | 0xf4),
                "unsupported retained C13 subsection"
            );
        }
        at = end.checked_add(3).context("C13 alignment overflow")? & !3;
        ensure!(at <= bytes.len(), "truncated C13 alignment");
    }
    Ok(())
}

pub(super) fn modules(
    reader: &crate::msf::Reader<'_>,
    dbi: &[u8],
    reindex: &Reindex,
    ids: &types::Records,
    global: &mut [u8],
) -> Result<BTreeMap<usize, Vec<u8>>> {
    crate::symbols::reindex_records(global, &reindex.map, ids)?;
    let end = 64usize
        .checked_add(u32_at(dbi, 24)? as usize)
        .context("DBI overflow")?;
    let mut at = 64;
    let mut modules = Vec::new();
    while at < end {
        ensure!(at + 64 <= end, "truncated DBI module");
        let stream = u16_at(dbi, at + 34)? as usize;
        // An import library's `<dll>` module has no stream.
        if stream != usize::from(u16::MAX) {
            ensure!(stream == 7 + modules.len(), "unexpected DBI module stream");
            ensure!(u32_at(dbi, at + 40)? == 0, "unsupported C11 module lines");
            modules.push((
                stream,
                u32_at(dbi, at + 36)? as usize,
                u32_at(dbi, at + 44)? as usize,
            ));
        }
        let a = types::cstring_end(dbi, at + 64)?;
        let b = types::cstring_end(dbi, a)?;
        at = b.checked_add(3).context("DBI alignment overflow")? & !3;
    }
    ensure!(at == end, "invalid DBI module table");
    modules
        .into_par_iter()
        .map(|(stream, symbols, c13)| {
            let mut data = reader.stream(stream)?.context("missing retained module")?;
            let line_end = symbols.checked_add(c13).context("module size overflow")?;
            // The global-reference list names records of the global stream,
            // which is reindexed as a whole above.
            let references = u32_at(&data, line_end)? as usize;
            ensure!(
                symbols >= 4
                    && u32_at(&data, 0)? == 4
                    && line_end
                        .checked_add(4)
                        .and_then(|end| end.checked_add(references))
                        == Some(data.len()),
                "unsupported retained module layout"
            );
            let map = if stream == 7 + reindex.owner {
                &reindex.predecessor
            } else {
                &reindex.map
            };
            crate::symbols::reindex_records(
                data.get_mut(4..symbols)
                    .context("truncated module symbols")?,
                map,
                ids,
            )?;
            if stream != 7 + reindex.owner {
                inlinees(
                    data.get_mut(symbols..line_end)
                        .context("truncated module lines")?,
                    map,
                )?;
            }
            Ok((stream, data))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn inlinee_repair_preserves_extra_files_and_rejects_removed_ids() {
        let map = Map {
            records: vec![Index {
                space: Space::Id,
                value: FIRST + 2,
            }]
            .into(),
            id_start: Some(0),
        };
        let mut data = Vec::new();
        for n in [0xf6u32, 28, 1, FIRST, 7, 19, 2, 23, 29] {
            data.extend_from_slice(&n.to_le_bytes());
        }
        let mut expected = data.clone();
        crate::put32(&mut expected, 12, FIRST + 2);
        inlinees(&mut data, &map).unwrap();
        assert_eq!(data, expected);
        crate::put32(&mut data, 12, FIRST);
        let removed = Map {
            records: vec![Index {
                space: Space::Id,
                value: u32::MAX,
            }]
            .into(),
            id_start: Some(0),
        };
        assert!(inlinees(&mut data, &removed).is_err());
        crate::put32(&mut data, 24, 3);
        assert!(inlinees(&mut data, &map).is_err());
    }
}
