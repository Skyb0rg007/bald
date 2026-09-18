//! Replay additions against a fixed baseline while preserving every baseline
//! type identity. The baseline's allocation order determines later indices.
use anyhow::{Context, Result, ensure};
use bald_codeview_types::*;
use bald_pdb_model::*;

pub struct Replay {
    pub local: Map,
    pub records: [Records; 2],
    pub mapping: [Vec<u32>; 2],
    pub after: [usize; 2],
}
fn raw_map(raw: &[u8], tpi: &mut Table, ipi: &mut Table) -> Result<Map> {
    let mut refs = Vec::new();
    let records = if raw.is_empty() {
        Vec::new()
    } else {
        ensure!(u32_at(raw, 0)? == 4, "unsupported type signature");
        record_iter(&raw[4..])
            .map(|r| parse_record(r?, &mut refs))
            .collect::<Result<Vec<_>>>()?
    };
    Ok(Map::embedded(merge_records(
        &records, &refs, None, tpi, ipi,
    )?))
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
pub fn inverse(mapping: &[Vec<u32>; 2], counts: [usize; 2]) -> Result<[Vec<u32>; 2]> {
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
    let mut dense = inverse(previous, [old[0].len(), old[1].len()])?;
    dense.iter_mut().for_each(|v| v.fill(0));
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
    let local = raw_map(raw, &mut tpi, &mut ipi)?;
    let new_after = [tpi.records.len(), ipi.records.len()];
    let probe = raw_map(baseline_raw, &mut tpi, &mut ipi)?;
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
        let slot = mapping[usize::from(a.space == Space::Id)]
            .get_mut((a.value - FIRST) as usize)
            .context("baseline index out of range")?;
        ensure!(*slot == 0 || *slot == b.value, "baseline alias split");
        *slot = b.value;
        let space = usize::from(a.space == Space::Id);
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
    inverse(&mapping, [records[0].len(), records[1].len()])?;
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
