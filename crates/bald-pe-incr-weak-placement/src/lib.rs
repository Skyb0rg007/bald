//! Coordinates for object-qualified weak defaults; no unrelated source reopens.
use bald_cache_codec::{Cursor, write_usize};
use bald_coff::CoffObject;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_record_types::Inputs;
use bald_pe_incr_state::state::{State, name_key};
use bald_relink_state_map::Tree;
use std::collections::BTreeSet;
fn encode(digest: [u8; 16], rows: &[(u128, u64, u32, u64)]) -> Vec<u8> {
    let mut bytes = digest.to_vec();
    write_usize(&mut bytes, rows.len());
    for (key, rva, out, len) in rows {
        bytes.extend_from_slice(&key.to_le_bytes());
        bytes.extend_from_slice(&rva.to_le_bytes());
        bytes.extend_from_slice(&out.to_le_bytes());
        bytes.extend_from_slice(&len.to_le_bytes());
    }
    bytes
}
pub fn cold(
    inputs: &Inputs<'_, '_>,
    digest: [u8; 16],
    needed: &BTreeSet<u128>,
    oi: usize,
) -> Option<Vec<u8>> {
    let mut rows = Vec::new();
    if !needed.is_empty() {
        let object = &inputs.objects[oi];
        let keys = bald_pe_incr_model::keys::section_keys(object, &inputs.prepared.comdats[oi]);
        for (si, key) in keys.iter().enumerate() {
            let key = name_key(key);
            if !needed.contains(&key) {
                continue;
            }
            let placement = inputs.prepared.placements[oi][si];
            if placement.dropped || placement.folded {
                return None;
            }
            let output = inputs.prepared.outsecs.get(placement.out.index())?;
            let header = object.sections.get(si)?;
            rows.push((
                key,
                output.rva.checked_add(placement.off)?,
                placement.out.index() as u32,
                u64::from(header.size_of_raw_data.max(header.virtual_size)),
            ));
        }
        if rows.len() != needed.len() {
            return None;
        }
    }
    Some(encode(digest, &rows))
}
pub fn update(
    tree: &mut Tree<'_>,
    state: &State<'_>,
    oi: usize,
    object: &CoffObject<'_>,
    layout: &Layout,
    needed: &BTreeSet<u128>,
) -> Option<()> {
    let mut rows = Vec::new();
    for section in &layout.detail.sections {
        let key = name_key(&section.key);
        if !needed.contains(&key) {
            continue;
        }
        let output = state.outputs.get(section.out as usize)?;
        rows.push((
            key,
            output.rva.checked_add(section.off)?,
            section.out,
            section.len,
        ));
    }
    if rows.len() != needed.len() {
        return None;
    }
    tree.set(
        oi as u128,
        Some(&encode(
            bald_pe_write_plan::coff_content_digest(object),
            &rows,
        )),
    )?;
    Some(())
}
pub fn resolve(
    tree: &Tree<'_>,
    state: &State<'_>,
    objects: &[(usize, CoffObject<'_>)],
    owner: u32,
    section: u128,
    offset: u32,
) -> Option<Resolved> {
    let bytes = tree.get(u128::from(owner))??;
    let mut c = Cursor::new(&bytes);
    let expected = objects
        .iter()
        .find(|(oi, _)| *oi == owner as usize)
        .map_or_else(
            || state.objects.get(owner as usize).map(|o| o.digest),
            |(_, o)| Some(bald_pe_write_plan::coff_content_digest(o)),
        )?;
    if c.array::<16>()? != expected {
        return None;
    }
    let rows = c.list(36, |c| {
        Some((
            u128::from_le_bytes(c.array::<16>()?),
            c.word()?,
            u32::from_le_bytes(c.array::<4>()?),
            c.word()?,
        ))
    })?;
    if !c.is_done() {
        return None;
    }
    let mut matched = rows.iter().filter(|row| row.0 == section);
    let &(_, rva, out, len) = matched.next()?;
    if matched.next().is_some() || u64::from(offset) > len {
        return None;
    }
    let output = state.outputs.get(out as usize)?;
    let rva = rva.checked_add(u64::from(offset))?;
    if rva < output.rva || rva > output.rva.checked_add(output.size)? {
        return None;
    }
    Some(Resolved::Defined { rva, out })
}
