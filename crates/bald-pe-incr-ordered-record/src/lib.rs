//! Record ordered-group blueprints alongside existing contribution runs.
mod ordinary;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_UNINITIALIZED_DATA, align_of_characteristics};
use bald_pe_incr_model::FIXED_RUN;
use bald_pe_incr_ordered_state::{Owner, Proof, Row, group};
use bald_pe_incr_refs::policy::fixed_position;
use bald_pe_write_prepare::Prepared;
use rayon::prelude::*;

// Same source traversal as ordinary cold-object runs. Default inputs allocate
// no ordered-group rows, shapes or key tables.
type Run = (u32, u64, u64, u32, bool);
pub type Runs = Vec<Vec<(u32, u64, u64)>>;
#[derive(Default)]
struct Capture {
    runs: Vec<Run>,
    rows: [Vec<Row>; 2],
    owners: Vec<Owner>,
}
fn exception_records(name: &[u8]) -> bool {
    name == b".pdata" || name.starts_with(b".pdata$") || name.starts_with(b".pdata.")
}

pub fn record(
    objects: &[CoffObject<'_>],
    prepared: &Prepared<'_>,
    hot: &[bool],
) -> (Runs, Proof<'static>) {
    if !prepared.out_index.contains_key(b".tls".as_slice())
        && !prepared.out_index.contains_key(b".CRT".as_slice())
    {
        return (ordinary::runs(objects, prepared, hot), Proof::default());
    }
    let mut captured = objects
        .par_iter()
        .enumerate()
        .fold(Capture::default, |mut capture, (oi, object)| {
            let placements = &prepared.placements[oi];
            let mut present = 0;
            for (si, placement) in placements.iter().enumerate() {
                if placement.dropped || placement.folded {
                    continue;
                }
                let name = object.section_name_at(si);
                if exception_records(name) {
                    continue;
                }
                let header = &object.sections[si];
                let size = if hot[oi] {
                    bald_pe_write_plan::incremental_slot(object, si)
                } else if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                    u64::from(header.size_of_raw_data.max(header.virtual_size))
                } else {
                    u64::from(header.size_of_raw_data)
                };
                let fixed = fixed_position(name);
                if (fixed || name == b".tls")
                    && let Some(id) = group(name)
                {
                    present |= 1 << id;
                    capture.rows[id].push(Row {
                        owner: oi as u32,
                        ordinal: si as u32,
                        output: placement.out.index() as u32,
                        alignment: align_of_characteristics(header.characteristics) as u32,
                        offset: placement.off,
                        len: size,
                        key: Vec::new(),
                        name: name.to_vec(),
                        definitions: Vec::new(),
                    });
                }
                if size != 0 {
                    capture.runs.push((
                        placement.out.index() as u32,
                        placement.off,
                        placement.off + size,
                        oi as u32,
                        fixed,
                    ));
                }
            }
            if present != 0 {
                // Raw geometry includes discarded siblings too. It excludes file
                // offsets, code bytes and unrelated sections, so ordinary body
                // edits preserve these proofs.
                let mut targets = vec![None; object.sections.len()];
                for (id, rows) in capture.rows.iter().enumerate() {
                    for (at, row) in rows
                        .iter()
                        .enumerate()
                        .rev()
                        .take_while(|(_, r)| r.owner == oi as u32)
                    {
                        targets[row.ordinal as usize] = Some((id, at));
                    }
                }
                for symbol in &object.symbols {
                    if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                        && symbol.section_number > 0
                        && let Some((id, at)) = targets[symbol.section_number as usize - 1]
                    {
                        capture.rows[id][at].definitions.push((
                            bald_pe_incr_ordered_state::symbol_key(object.symbol_name(symbol)),
                            symbol.value,
                        ));
                    }
                }
                for rows in &mut capture.rows {
                    for row in rows.iter_mut().rev().take_while(|r| r.owner == oi as u32) {
                        row.definitions.sort_unstable_by_key(|d| d.0);
                        row.definitions.dedup_by_key(|d| d.0);
                    }
                }
                let mut ordinals = std::collections::BTreeMap::<&[u8], usize>::new();
                let mut raw_groups = 0;
                let mut bytes: [Vec<u8>; 2] = std::array::from_fn(|_| Vec::new());
                for (si, header) in object.sections.iter().enumerate() {
                    let name = object.section_name_at(si);
                    if let Some(id) = group(name) {
                        raw_groups |= 1 << id;
                        bald_cache_codec::write_blob(&mut bytes[id], name);
                        let ordinal =
                            if bald_pe_incr_model::keys::numbered(prepared.comdats[oi][si]) {
                                let next = ordinals.entry(name).or_default();
                                let value = *next;
                                *next += 1;
                                value
                            } else {
                                0
                            };
                        let key = bald_pe_incr_model::keys::section_key(
                            object,
                            &prepared.comdats[oi],
                            si,
                            ordinal,
                        );
                        bald_cache_codec::write_blob(&mut bytes[id], &key);
                        if let Some((id, at)) = targets[si] {
                            capture.rows[id][at].key = key;
                        }
                        for value in [
                            header.size_of_raw_data,
                            header.virtual_size,
                            header.characteristics,
                        ] {
                            bytes[id].extend_from_slice(&value.to_le_bytes());
                        }
                    }
                }
                let shapes = bytes.map(|bytes| {
                    if bytes.is_empty() {
                        [0; 16]
                    } else {
                        twox_hash::XxHash3_128::oneshot(&bytes).to_le_bytes()
                    }
                });
                capture.owners.push(Owner {
                    id: oi as u32,
                    groups: raw_groups,
                    shapes,
                });
            }
            capture
        })
        .reduce(Capture::default, |mut a, mut b| {
            a.runs.append(&mut b.runs);
            a.owners.append(&mut b.owners);
            for (a, b) in a.rows.iter_mut().zip(&mut b.rows) {
                a.append(b);
            }
            a
        });
    captured.runs.par_sort_unstable_by_key(|row| (row.0, row.1));
    captured.owners.sort_unstable_by_key(|owner| owner.id);
    let mut runs = vec![Vec::new(); objects.len()];
    let mut i = 0;
    while i < captured.runs.len() {
        let (out, start, mut end, owner, fixed) = captured.runs[i];
        let mut j = i + 1;
        while j < captured.runs.len()
            && captured.runs[j].0 == out
            && captured.runs[j].3 == owner
            && captured.runs[j].4 == fixed
            && captured.runs[j].1 <= end + 64
        {
            end = end.max(captured.runs[j].2);
            j += 1;
        }
        runs[owner as usize].push((out | if fixed { FIXED_RUN } else { 0 }, start, end - start));
        i = j;
    }
    (
        runs,
        Proof::record([&captured.rows[0], &captured.rows[1]], &captured.owners),
    )
}
