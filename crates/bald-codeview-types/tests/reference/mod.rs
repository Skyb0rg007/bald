use anyhow::{Result, ensure};
use bald_codeview_types::{FIRST, Map, Space, StableRecord, parse_record, records, u32_at};
use bald_pdb_model::{put16, put32};
fn pad_record(bytes: &mut Vec<u8>) {
    let pad = (4 - bytes.len() % 4) % 4;
    for i in (1..=pad).rev() {
        bytes.push(0xf0 + i as u8);
    }
}
pub fn stable_graph_records(old: &[u8], new: &[u8], map: &Map) -> Result<Vec<StableRecord>> {
    if old.is_empty() && new.is_empty() {
        return Ok(Vec::new());
    }
    ensure!(
        u32_at(old, 0)? == 4 && u32_at(new, 0)? == 4,
        "unsupported incremental type signature"
    );
    let old = records(&old[4..])?;
    let new = records(&new[4..])?;
    ensure!(
        old.len() == new.len() && old.len() == map.records.len(),
        "type graph size changed"
    );
    let mut output = Vec::with_capacity(old.len());
    for (i, (old, new)) in old.iter().zip(&new).enumerate() {
        let mut a = Vec::new();
        let mut b = Vec::new();
        let ra = parse_record(old, &mut a)?;
        let rb = parse_record(new, &mut b)?;
        ensure!(
            ra.space == rb.space && a.len() == b.len(),
            "type graph shape changed"
        );
        for (a, b) in a.iter().zip(&b) {
            ensure!(
                a.at == b.at
                    && a.space == b.space
                    && (u32_at(old, a.at as usize)? == u32_at(new, b.at as usize)?
                        || (a.space == Space::Type
                            && u32_at(old, a.at as usize)? < FIRST
                            && u32_at(new, b.at as usize)? < FIRST)),
                "type graph edge changed"
            );
        }
        let remap_record = |record: &[u8]| -> Result<Vec<u8>> {
            let mut bytes = record.to_vec();
            for r in &a {
                let v = map.remap(u32_at(record, r.at as usize)?, r.space)?;
                put32(&mut bytes, r.at as usize, v);
            }
            pad_record(&mut bytes);
            let len = u16::try_from(bytes.len() - 2)?;
            put16(&mut bytes, 0, len);
            Ok(bytes)
        };
        output.push(StableRecord {
            index: map.records[i],
            old: remap_record(old)?,
            new: remap_record(new)?,
        });
    }
    Ok(output)
}
