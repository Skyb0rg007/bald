//! Small PE32 fixed-layout edits can retain the narrow snapshot and the
//! re-placing state together. Later growth still has its original proof.
use bald_coff::CoffObject;
use bald_pe_incr::Patched;
use bald_pe_incr_pdb::{PdbInput, PdbWrites};
use bald_pe_incr_state::state::State;
use bald_pe_incremental::incremental;
use std::collections::BTreeMap;

/// Prepare a narrow edit only when the legacy proof freezes all bindings,
/// relocation fields, type records and contribution lengths. It cannot move
/// sections, change the type/global maps, or introduce interior references.
pub fn patch<D: AsRef<[u8]>>(
    encoded: &[u8],
    snapshot: Option<&[u8]>,
    changed: &BTreeMap<String, D>,
    removed: &[String],
    output: &[u8],
    pdb: Option<&PdbInput<'_>>,
    phase: &mut dyn FnMut(&str),
) -> Option<(Patched, Vec<u8>)> {
    if !removed.is_empty() || output.len() > 1 << 20 {
        return None;
    }
    let pe = u32::from_le_bytes(output.get(0x3c..0x40)?.try_into().ok()?) as usize;
    if output.get(pe + 4..pe + 6)? != bald_coff_types::IMAGE_FILE_MACHINE_I386.to_le_bytes() {
        return None;
    }
    let snapshot = snapshot?;
    let mut plan = incremental::prepare(snapshot, changed, output).ok()?;
    if !plan.is_shallow() {
        return None;
    }
    let mut state = State::decode(encoded)?;
    if state.machine != bald_coff_types::IMAGE_FILE_MACHINE_I386
        || incremental::recorded_generation(snapshot) != Some(state.revision)
        || snapshot.get(48..64)? != state.image_hash
    {
        return None;
    }
    let at = pe.checked_add(24 + 96 + 9 * 8)?;
    let metadata = output.get(at..at.checked_add(16)?)? != [0; 16];
    let headers = if metadata {
        Some(bald_pe_incr_tables::headers::Headers::parse(output)?)
    } else {
        None
    };
    if let Some(headers) = &headers {
        // CFG table bindings need general replacement when their owner changes.
        if bald_pe_incr_guard::enabled(&state) {
            let (rva, size) = headers.directory(output, 10)?;
            if rva != 0 && size != 0 {
                let start = usize::try_from(headers.file_offset(u64::from(rva))?).ok()?;
                let end = start.checked_add(size as usize)?;
                if plan
                    .writes
                    .iter()
                    .any(|(at, bytes)| *at < end && start < at.saturating_add(bytes.len()))
                {
                    return None;
                }
            }
        }
    }
    for (name, data) in changed {
        let index = state.objects.iter().position(|o| &o.name == name)?;
        let object = CoffObject::parse(name, data.as_ref()).ok()?;
        let roles = bald_pe_comdat::comdat_info(&object).ok()?;
        let keys = bald_pe_incr_model::keys::section_keys(&object, &roles);
        for slot in &state.objects[index].detail.as_ref()?.sections {
            let si = keys.iter().position(|key| key == &slot.key)?;
            if slot.len != u64::from(object.sections[si].size_of_raw_data) {
                return None;
            }
        }
        state.objects[index].digest = bald_pe_write_plan::coff_content_digest(&object);
    }
    let pdb = match pdb {
        None => None,
        Some(pdb) => {
            let reader = bald_pe_pdb::PatchReader::new(pdb.bytes)?;
            let at = reader.guid_offset()?;
            let old_guid = pdb.bytes.get(at..at + 16)?;
            let [types, globals] = pdb.uses?;
            let mut uses = bald_pdb_uses::uses::Uses::decode(types, globals, old_guid)?;
            let writes =
                incremental::prepare_pdb(&mut plan, pdb.bytes, pdb.page_size, phase).ok()?;
            Some(PdbWrites {
                writes: writes.writes,
                len: writes.len,
                states: Vec::new(),
                uses: Some(uses.writes(plan.guid)),
            })
        }
    };
    let mut image = bald_pe_incr_image::image::Image::new(output);
    for (at, bytes) in &plan.writes {
        image.write(*at, bytes).ok()?;
    }
    if let Some(headers) = &headers {
        plan.writes
            .extend(bald_pe_incr_metadata::fixed::repair(&mut state, headers, &mut image).ok()?);
    }
    image.discard_unchanged_pages();
    if let Some(write) = image.refresh_pe_checksum().ok()? {
        plan.writes.push(write);
    }
    if !plan.writes.is_empty() {
        state.image_hash = image.digest(&[]);
    }
    state.revision = bald_cache_generation::fresh();
    let mut snapshot = plan.snapshot;
    incremental::bind_revision(&mut snapshot, state.revision)?;
    let snapshot = incremental::finish_snapshot_digest(snapshot, state.image_hash);
    phase("pe-narrow");
    Some((
        Patched {
            extra_inputs: Vec::new(),
            absolute: None,
            revision: state.revision,
            writes: plan.writes,
            len: output.len(),
            pdb,
            state: state.tail(),
        },
        snapshot,
    ))
}
