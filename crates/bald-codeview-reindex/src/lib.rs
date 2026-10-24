//! Replay additions against a fixed baseline while preserving every baseline
//! type identity. The baseline's allocation order determines later indices.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::{
    FIRST, Map, Records, Reference, Space, Table, embedded_map, parse_record, u32_at,
};
use bald_pdb_model::put32;

pub struct Replay {
    pub local: Map,
    pub records: [Records; 2],
    pub mapping: [Vec<u32>; 2],
    pub after: [usize; 2],
}

fn translate_into(
    record: &[u8],
    mapping: &[Vec<u32>; 2],
    out: &mut Vec<u8>,
    refs: &mut Vec<Reference>,
) -> Result<()> {
    refs.clear();
    parse_record(record, refs)?;
    out.clear();
    out.extend_from_slice(record);
    for r in refs {
        let value = u32_at(record, r.at as usize)?;
        if value < FIRST {
            continue;
        }
        let value = *mapping[usize::from(r.space == Space::Id)]
            .get((value - FIRST) as usize)
            .context("invalid baseline type reference")?;
        ensure!(value >= FIRST, "baseline dependency disappeared");
        put32(out, r.at as usize, value);
    }
    Ok(())
}

#[cfg(test)]
fn inverse(mapping: &[Vec<u32>; 2], counts: [usize; 2]) -> Result<[Vec<u32>; 2]> {
    let mut inverse = [vec![0; counts[0]], vec![0; counts[1]]];
    for space in 0..2 {
        for (i, &value) in mapping[space].iter().enumerate() {
            let at = value.checked_sub(FIRST).context("invalid baseline index")? as usize;
            let slot = inverse[space]
                .get_mut(at)
                .context("baseline index out of range")?;
            ensure!(*slot == 0, "baseline type identities merged");
            *slot = FIRST + u32::try_from(i)?;
        }
    }
    Ok(inverse)
}

#[inline(never)]
fn validate_unique(
    mapping: &[Vec<u32>; 2],
    counts: [usize; 2],
    scratch: &mut [Vec<u32>; 2],
) -> Result<()> {
    for space in 0..2 {
        if mapping[space].is_empty() {
            continue;
        }
        let words = counts[space].div_ceil(32);
        if scratch[space].len() < words {
            scratch[space].resize(words, 0);
        }
        scratch[space][..words].fill(0);
        for &value in &mapping[space] {
            let at = value.checked_sub(FIRST).context("invalid baseline index")? as usize;
            ensure!(at < counts[space], "baseline index out of range");
            let bit = 1u32 << (at % 32);
            let slot = &mut scratch[space][at / 32];
            ensure!(*slot & bit == 0, "baseline type identities merged");
            *slot |= bit;
        }
    }
    Ok(())
}

pub fn replay(
    raw: &[u8],
    baseline_raw: &[u8],
    baseline_map: &Map,
    old: &[Records; 2],
    previous: &[Vec<u32>; 2],
    before: [usize; 2],
    after: [usize; 2],
) -> Result<Replay> {
    // Reconstruct baseline order through the retained permutation, without
    // materializing another copy of every type stream. New-only predecessor
    // records deliberately have no mapping: baseline records cannot use them.
    let counts = [old[0].len(), old[1].len()];
    let mut dense = [vec![0; counts[0]], vec![0; counts[1]]];
    validate_unique(previous, counts, &mut dense)?;
    // Only the bitmap prefix was touched; the rest of each translation map
    // is still zero. Neither validation needs the inverse's actual values.
    for values in &mut dense {
        let words = values.len().div_ceil(32);
        values[..words].fill(0);
    }
    let mut tpi = Table::default();
    let mut ipi = Table::default();
    for (space, table) in [&mut tpi, &mut ipi].into_iter().enumerate() {
        ensure!(
            before[space] <= after[space] && after[space] <= previous[space].len(),
            "invalid baseline allocation range"
        );
        table.records.offsets.reserve(old[space].len());
        table.records.bytes.reserve(old[space].bytes.len());
        table.heads.reserve(old[space].len());
        table.next.reserve(old[space].len());
        for (i, &index) in previous[space].iter().take(before[space]).enumerate() {
            ensure!(index == FIRST + i as u32, "type prefix moved");
            dense[space][i] = index;
            let r = old[space].get(i).context("missing baseline prefix")?;
            ensure!(
                table.insert(r)? == FIRST + i as u32,
                "duplicate baseline type"
            );
        }
    }
    let local = embedded_map(raw, &mut tpi, &mut ipi)?;
    let new_after = [tpi.records.len(), ipi.records.len()];
    let probe = embedded_map(baseline_raw, &mut tpi, &mut ipi)?;
    ensure!(
        new_after == [tpi.records.len(), ipi.records.len()],
        "edit removes or changes a baseline type"
    );
    ensure!(
        probe.records.len() == baseline_map.records.len(),
        "baseline map mismatch"
    );
    let mut mapping = [vec![0; previous[0].len()], vec![0; previous[1].len()]];
    for space in 0..2 {
        for (i, value) in mapping[space].iter_mut().take(before[space]).enumerate() {
            *value = FIRST + i as u32;
        }
    }
    for (a, b) in baseline_map.records.iter().zip(probe.records.iter()) {
        ensure!(a.space == b.space, "baseline namespace changed");
        let space = usize::from(a.space == Space::Id);
        let slot = mapping[space]
            .get_mut((a.value - FIRST) as usize)
            .context("baseline index out of range")?;
        ensure!(*slot == 0 || *slot == b.value, "baseline alias split");
        *slot = b.value;
        dense[space][(previous[space][(a.value - FIRST) as usize] - FIRST) as usize] = b.value;
    }
    // TPI records depend on TPI; IPI records may depend on both namespaces.
    // Missing/forward references are rejected by translate_into(), not guessed.
    let mut bytes = Vec::new();
    let mut refs = Vec::new();
    for (space, table) in [&mut tpi, &mut ipi].into_iter().enumerate() {
        ensure!(
            mapping[space][..after[space]].iter().all(|v| *v >= FIRST),
            "incomplete baseline module map"
        );
        for i in after[space]..previous[space].len() {
            let current = (previous[space][i] - FIRST) as usize;
            translate_into(
                old[space].get(current).context("missing baseline type")?,
                &dense,
                &mut bytes,
                &mut refs,
            )?;
            let index = table.insert(&bytes)?;
            mapping[space][i] = index;
            dense[space][current] = index;
        }
    }
    let records = [tpi.records, ipi.records];
    // Translation is finished: its storage can hold the final bitmap too.
    validate_unique(&mapping, [records[0].len(), records[1].len()], &mut dense)?;
    Ok(Replay {
        local,
        records,
        mapping,
        after: new_after,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bitmap_validation_matches_inverse_for_sparse_permutations_and_errors() {
        let mut state = 0x123456789abcdef0u64;
        for counts in [[0, 0], [1, 33], [31, 32], [33, 257], [1025, 65]] {
            for trial in 0..100 {
                let mut mapping = [Vec::new(), Vec::new()];
                for space in 0..2 {
                    mapping[space].extend((0..counts[space]).map(|i| FIRST + i as u32));
                    for i in (1..mapping[space].len()).rev() {
                        state ^= state << 13;
                        state ^= state >> 7;
                        state ^= state << 17;
                        mapping[space].swap(i, state as usize % (i + 1));
                    }
                    if trial % 2 == 0 {
                        mapping[space].truncate(counts[space] / 2);
                    }
                }
                match trial % 5 {
                    0 => mapping[0].push(0),
                    1 => mapping[1].push(FIRST + counts[1] as u32),
                    2 if !mapping[0].is_empty() => mapping[0].push(mapping[0][0]),
                    _ => {}
                }
                // Include stale nonzero words, smaller buffers requiring growth,
                // and larger buffers whose allocations should be retained.
                let len = if trial % 3 == 0 { 0 } else { 2048 };
                let mut scratch = [vec![u32::MAX; len], vec![u32::MAX; len]];
                let expected = inverse(&mapping, counts).map(|_| ());
                let actual = validate_unique(&mapping, counts, &mut scratch);
                assert_eq!(
                    actual.map_err(|e| e.to_string()),
                    expected.map_err(|e| e.to_string()),
                    "counts={counts:?}, trial={trial}"
                );
                if len != 0 {
                    assert_eq!(scratch[0].capacity(), len);
                    assert_eq!(scratch[1].capacity(), len);
                }
            }
        }
    }
    #[test]
    fn baseline_permutations_reject_aliases_missing_types_and_new_dependencies() {
        assert!(inverse(&[vec![FIRST, FIRST], vec![]], [2, 0]).is_err());
        assert!(inverse(&[vec![FIRST + 1], vec![]], [1, 0]).is_err());
        assert!(inverse(&[vec![0], vec![]], [1, 0]).is_err());
        let mut types = Records::default();
        // The only baseline record unexpectedly refers to a later, new type.
        let mut modifier = vec![10, 0, 1, 0x10];
        modifier.extend_from_slice(&(FIRST + 1).to_le_bytes());
        modifier.extend_from_slice(&[1, 0, 0xf2, 0xf1]);
        types.push(&modifier).unwrap();
        put32(&mut modifier, 4, 0x74);
        types.push(&modifier).unwrap();
        assert!(
            replay(
                &[],
                &[],
                &Map::default(),
                &[types, Records::default()],
                &[vec![FIRST], vec![]],
                [0; 2],
                [0; 2]
            )
            .is_err()
        );
    }
}
