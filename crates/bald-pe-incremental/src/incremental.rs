//! Checked COFF contribution snapshots. Direct C13 patches handle fixed ranges;
//! stable-layout replay also repairs changed modules and uniquely owned types.
//! Every path preserves resolution, layout and global symbol identities.
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_incremental_debug as advanced;
use bald_pe_write_plan::{GuidHash, coff_content_digest};
use bald_pe_write_prepare::Prepared;
use std::collections::BTreeMap;
const MAGIC: &[u8; 8] = b"BPEPATCH";
fn hash(bytes: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0, bytes)
}

fn seal(mut bytes: Vec<u8>) -> Vec<u8> {
    let digest = hash(&bytes[24..]);
    bytes[8..24].copy_from_slice(&digest.to_le_bytes());
    bytes
}
#[derive(Clone)]
struct Slot {
    section: usize,
    output: usize,
    len: usize,
    capacity: usize,
    fill: u32,
    windows: Vec<(usize, usize)>,
}
struct DebugSlot {
    range: bald_pdb_model::C13Patch,
    digest: [u8; 16],
}
fn shape(object: &CoffObject<'_>, slots: &[Slot], debug: &[DebugSlot]) -> Option<[u8; 16]> {
    let mut proof = Vec::new();
    let header = &object.header;
    let mut by_section = vec![None; object.sections.len()];
    for slot in slots {
        let entry = by_section.get_mut(slot.section)?;
        if entry.replace(slot).is_some() {
            return None;
        }
    }
    let mut debug_sections = vec![Vec::new(); object.sections.len()];
    for slot in debug {
        debug_sections
            .get_mut(slot.range.section)?
            .push(&slot.range);
    }
    for ranges in &mut debug_sections {
        ranges.sort_unstable_by_key(|r| r.input);
    }
    for value in [
        header.machine as usize,
        header.number_of_sections as usize,
        header.number_of_symbols as usize,
        header.size_of_optional_header as usize,
        header.characteristics as usize,
    ] {
        put(&mut proof, value);
    }
    for (si, sh) in object.sections.iter().enumerate() {
        blob(&mut proof, object.section_name_at(si));
        let slot = by_section[si];
        let bytes = object.section_data(sh);
        let size = if let Some(slot) = slot {
            if bald_pe_write_plan::incremental_slot(object, si) as usize != slot.capacity {
                return None;
            }
            for &(a, b) in &slot.windows {
                proof.extend_from_slice(&hash(bytes.get(a..b)?).to_le_bytes());
            }
            slot.capacity
        } else {
            let ranges = &debug_sections[si];
            let mut at = 0;
            for range in ranges {
                if object.section_name_at(si) != b".debug$S" || range.input < at {
                    return None;
                }
                proof.extend_from_slice(&hash(bytes.get(at..range.input)?).to_le_bytes());
                put(&mut proof, range.input);
                put(&mut proof, range.len);
                at = range.input.checked_add(range.len)?;
            }
            proof.extend_from_slice(&hash(bytes.get(at..)?).to_le_bytes());
            sh.size_of_raw_data as usize
        };
        for value in [
            size,
            sh.virtual_size as usize,
            sh.virtual_address as usize,
            sh.characteristics as usize,
            sh.number_of_line_numbers as usize,
        ] {
            put(&mut proof, value);
        }
        let relocations = object.relocs(si);
        put(&mut proof, relocations.len());
        for reloc in relocations {
            put(&mut proof, reloc.virtual_address as usize);
            put(&mut proof, reloc.symbol.index());
            put(&mut proof, reloc.rtype as usize);
        }
    }
    let mut i = 0;
    while i < object.symbols.len() {
        let symbol = &object.symbols[i];
        blob(&mut proof, object.symbol_name(symbol));
        for value in [
            symbol.value as usize,
            symbol.section_number as u32 as usize,
            symbol.sym_type as usize,
            symbol.storage_class as usize,
            symbol.aux_count as usize,
        ] {
            put(&mut proof, value);
        }
        if symbol.aux_count != 0 {
            let first = object.first_aux_record(i)?;
            let at = (first.as_ptr() as usize).checked_sub(object.data.as_ptr() as usize)?;
            let mut aux = object
                .data
                .get(at..at.checked_add(first.len() * symbol.aux_count as usize)?)?
                .to_vec();
            if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_STATIC
                && symbol.value == 0
                && symbol.sym_type == 0
                && symbol.aux_count == 1
                && symbol.section_number > 0
                && let Some(slot) = by_section
                    .get(symbol.section_number as usize - 1)
                    .copied()
                    .flatten()
            {
                aux.get_mut(..4)?
                    .copy_from_slice(&(slot.capacity as u32).to_le_bytes());
                aux.get_mut(8..12)?.fill(0);
            }
            if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_STATIC
                && symbol.value == 0
                && symbol.sym_type == 0
                && symbol.aux_count == 1
                && symbol.section_number > 0
                && debug_sections
                    .get(symbol.section_number as usize - 1)
                    .is_some_and(|r| !r.is_empty())
            {
                aux.get_mut(8..12)?.fill(0);
            }
            blob(&mut proof, &aux);
        }
        i += 1 + symbol.aux_count as usize;
    }
    Some(hash(&proof).to_le_bytes())
}
fn write_slot(out: &mut Vec<u8>, slot: &Slot) {
    for n in [
        slot.section,
        slot.output,
        slot.len,
        slot.capacity,
        slot.fill as usize,
        slot.windows.len(),
    ] {
        put(out, n);
    }
    for &(a, b) in &slot.windows {
        put(out, a);
        put(out, b);
    }
}
#[expect(clippy::too_many_arguments)]
pub fn record(
    objects: &[CoffObject<'_>],
    imports: &[ShortImport],
    prepared: &Prepared<'_>,
    image: &[u8],
    protected: Option<usize>,
    debug_ranges: &[Vec<bald_pdb_model::C13Patch>],
    inputs: Option<&rustc_hash::FxHashSet<String>>,
    symbols: &crate::symbols::Symbols<'_>,
    imports_at: &crate::symbols::ImportAddresses,
    numbers: &[u16],
    options: &bald_pe_write_plan::PeOptions,
    states: &[Vec<u8>],
) -> Vec<u8> {
    let mut out = MAGIC.to_vec();
    out.extend_from_slice(&[0; 16]);
    let guid_offset = prepared
        .debug_plan
        .as_ref()
        .filter(|d| d.record_size != 0)
        .map(|d| prepared.outsecs[d.out.index()].file_off + d.record_off + 4);
    put(&mut out, guid_offset.map_or(usize::MAX, |n| n as usize));
    if let Some(at) = guid_offset {
        out.extend_from_slice(&image[at as usize..at as usize + 16]);
    } else {
        out.extend_from_slice(&[0; 16]);
    }
    out.extend_from_slice(&hash(image).to_le_bytes());
    put(&mut out, objects.len());
    for (oi, object) in objects.iter().enumerate() {
        blob(&mut out, object.name.as_bytes());
        out.extend_from_slice(&coff_content_digest(object));
        if inputs.is_some_and(|inputs| !inputs.contains(&object.name)) {
            // Keep its GUID digest, but no contribution proof: changed-input
            // notes identify the archive file, never this embedded member.
            out.extend_from_slice(&[0; 16]);
            put(&mut out, 0);
            put(&mut out, 0);
            blob(&mut out, &[]);
            continue;
        }
        let mut slots = Vec::new();
        for (si, sh) in object.sections.iter().enumerate() {
            let placement = prepared.placements[oi][si];
            if matches!(prepared.comdats[oi][si], Some(bald_pe_comdat::Comdat::Leader { selection, .. }) if selection != bald_coff_types::IMAGE_COMDAT_SELECT_ANY)
            {
                continue;
            }
            let name = object.section_name_at(si);
            let editable = [b".text".as_slice(), b".data", b".rdata"]
                .iter()
                .any(|prefix| {
                    name == *prefix
                        || name
                            .strip_prefix(*prefix)
                            .is_some_and(|tail| tail.starts_with(b"$"))
                });
            if !editable
                || placement.dropped
                || placement.folded
                || sh.size_of_raw_data == 0
                || sh.characteristics & bald_coff_types::IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
            {
                continue;
            }
            let len = sh.size_of_raw_data as usize;
            let mut windows: Vec<_> = object
                .relocs(si)
                .map(|r| {
                    let at = r.virtual_address as usize;
                    (
                        at.saturating_sub(8).min(len),
                        at.saturating_add(16).min(len),
                    )
                })
                .collect();
            let output =
                (prepared.outsecs[placement.out.index()].file_off + placement.off) as usize;
            if output.checked_add(len).is_none_or(|end| end > image.len()) {
                continue;
            }
            if let Some(at) = protected {
                let end = at.saturating_add(4);
                if at < output + len && end > output {
                    windows.push((at.saturating_sub(output), end.min(output + len) - output));
                }
            }
            slots.push(Slot {
                section: si,
                output,
                len,
                capacity: bald_pe_write_plan::incremental_slot(object, si) as usize,
                fill: if prepared.outsecs[placement.out.index()].chars
                    & bald_coff_types::IMAGE_SCN_CNT_CODE
                    == 0
                {
                    0
                } else if prepared.arm64 {
                    0xd420_0020
                } else {
                    0xcccc_cccc
                },
                windows,
            });
        }
        let debug: Vec<_> = debug_ranges
            .get(oi)
            .into_iter()
            .flatten()
            .map(|range| {
                let data = object.section_data(&object.sections[range.section]);
                DebugSlot {
                    range: range.clone(),
                    digest: hash(&data[range.input..range.input + range.len]).to_le_bytes(),
                }
            })
            .collect();
        let fingerprint = shape(object, &slots, &debug).unwrap_or([0; 16]);
        out.extend_from_slice(&fingerprint);
        put(&mut out, slots.len());
        for slot in slots {
            write_slot(&mut out, &slot);
        }
        write_debug(&mut out, &debug);
        let broad = advanced::record(
            oi,
            object,
            prepared,
            symbols,
            imports_at,
            numbers,
            options,
            image,
            protected,
            states.get(oi).map_or(&[], Vec::as_slice),
        )
        .unwrap_or_default();
        blob(&mut out, &broad);
    }
    put(&mut out, imports.len() * 7);
    for import in imports {
        for bytes in [
            &import.machine.to_le_bytes()[..],
            import.dll.as_bytes(),
            import.name.as_bytes(),
            import.import_name.as_bytes(),
            &import.import_type.to_le_bytes(),
            &import.name_type.to_le_bytes(),
            &import.ordinal_or_hint.to_le_bytes(),
        ] {
            blob(&mut out, bytes);
        }
    }
    seal(out)
}
fn write_debug(out: &mut Vec<u8>, slots: &[DebugSlot]) {
    put(out, slots.len());
    for slot in slots {
        let r = &slot.range;
        for n in [r.section, r.input, r.c13, r.len] {
            put(out, n);
        }
        out.extend_from_slice(&slot.digest);
    }
}
struct PdbPatch {
    stream: usize,
    from_end: usize,
    bytes: Vec<u8>,
    before: [u8; 16],
}
/// An output patch fully constructed and bounds-checked before any mutation.
pub struct Plan {
    pub writes: Vec<(usize, Vec<u8>)>,
    pdb_patches: Vec<PdbPatch>,
    advanced: Vec<advanced::Change>,
    state_ranges: Vec<(usize, usize, usize)>,
    pub old_guid: [u8; 16],
    pub guid: [u8; 16],
    pub snapshot: Vec<u8>,
}
pub fn prepare(encoded: &[u8], changed: &BTreeMap<String, Vec<u8>>, image: &[u8]) -> Option<Plan> {
    if encoded.get(..8)? != MAGIC || encoded.get(8..24)? != hash(encoded.get(24..)?).to_le_bytes() {
        return None;
    }
    let mut cur = Cursor::new(&encoded[24..]);
    let guid_offset = cur.num()?;
    let old_guid = cur.array::<16>()?;
    if guid_offset != usize::MAX
        && image.get(guid_offset..guid_offset.checked_add(16)?)? != old_guid
    {
        return None;
    }
    let image_hash = cur.array::<16>()?;
    if image_hash != hash(image).to_le_bytes() {
        return None;
    }
    let count = cur.num()?;
    if count > cur.remaining_len() / 48 {
        return None;
    }
    let mut snapshot = MAGIC.to_vec();
    snapshot.extend_from_slice(&[0; 16]);
    put(&mut snapshot, guid_offset);
    snapshot.extend_from_slice(&old_guid);
    snapshot.extend_from_slice(&image_hash);
    put(&mut snapshot, count);
    let mut guid = GuidHash::new();
    let mut writes = Vec::new();
    let mut pdb_patches = Vec::new();
    let mut advanced = Vec::new();
    let mut state_ranges = Vec::new();
    let mut found = 0;
    for oi in 0..count {
        let name = std::str::from_utf8(cur.blob()?).ok()?;
        let mut digest = cur.array::<16>()?;
        let mut fingerprint = cur.array::<16>()?;
        let n = cur.num()?;
        if n > cur.remaining_len() / 48 {
            return None;
        }
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            let section = cur.num()?;
            let output = cur.num()?;
            let len = cur.num()?;
            let capacity = cur.num()?;
            let fill = u32::try_from(cur.num()?).ok()?;
            if len > capacity || !matches!(fill, 0 | 0xcccc_cccc | 0xd420_0020) {
                return None;
            }
            let nw = cur.num()?;
            image.get(output..output.checked_add(capacity)?)?;
            if nw > cur.remaining_len() / 16 {
                return None;
            }
            let mut windows = Vec::with_capacity(nw);
            for _ in 0..nw {
                let a = cur.num()?;
                let b = cur.num()?;
                if a > b || b > len {
                    return None;
                }
                windows.push((a, b));
            }
            slots.push(Slot {
                section,
                output,
                len,
                capacity,
                fill,
                windows,
            });
        }
        let nd = cur.num()?;
        if nd > cur.remaining_len() / 48 {
            return None;
        }
        let mut debug = Vec::with_capacity(nd);
        for _ in 0..nd {
            let range = bald_pdb_model::C13Patch {
                section: cur.num()?,
                input: cur.num()?,
                c13: cur.num()?,
                len: cur.num()?,
            };
            if range.len == 0 || range.c13 < range.len.checked_add(4)? {
                return None;
            }
            debug.push(DebugSlot {
                range,
                digest: cur.array::<16>()?,
            });
        }
        let mut broad = cur.blob()?.to_vec();
        if let Some(data) = changed.get(name) {
            found += 1;
            let object = CoffObject::parse(name, data).ok()?;
            digest = coff_content_digest(&object);
            if fingerprint == [0; 16]
                || shape(&object, &slots, &debug) != Some(fingerprint)
                || (guid_offset != usize::MAX
                    && slots.iter().any(|s| {
                        object
                            .sections
                            .get(s.section)
                            .is_none_or(|h| h.size_of_raw_data as usize != s.len)
                    }))
            {
                let patch = advanced::prepare(oi, &object, &broad, image)?;
                writes.extend(patch.writes);
                broad = patch.encoded;
                advanced.push(patch.change);
                // The old direct C13 mapping no longer describes this module.
                fingerprint = [0; 16];
            } else {
                for slot in &mut debug {
                    let range = &slot.range;
                    let data = object.section_data(object.sections.get(range.section)?);
                    let bytes = data.get(range.input..range.input.checked_add(range.len)?)?;
                    let next = hash(bytes).to_le_bytes();
                    if next != slot.digest {
                        pdb_patches.push(PdbPatch {
                            stream: 7 + oi,
                            from_end: range.c13,
                            bytes: bytes.to_vec(),
                            before: slot.digest,
                        });
                        slot.digest = next;
                    }
                }
                for slot in &mut slots {
                    let mut bytes = object
                        .section_data(object.sections.get(slot.section)?)
                        .to_vec();
                    if guid_offset != usize::MAX && bytes.len() != slot.len {
                        return None;
                    }
                    slot.len = bytes.len();
                    let length = bytes.len();
                    bytes.resize(slot.capacity, 0);
                    for (i, byte) in bytes.iter_mut().enumerate().skip(length) {
                        *byte = slot.fill.to_le_bytes()[(slot.output + i) % 4];
                    }
                    for &(a, b) in &slot.windows {
                        bytes
                            .get_mut(a..b)?
                            .copy_from_slice(image.get(slot.output + a..slot.output + b)?);
                    }
                    writes.push((slot.output, bytes));
                }
            }
        }
        guid.mix(&digest);
        blob(&mut snapshot, name.as_bytes());
        snapshot.extend_from_slice(&digest);
        snapshot.extend_from_slice(&fingerprint);
        put(&mut snapshot, n);
        for slot in slots {
            write_slot(&mut snapshot, &slot);
        }
        write_debug(&mut snapshot, &debug);
        if !broad.is_empty() {
            state_ranges.push((oi, snapshot.len(), broad.len() + 8));
        }
        blob(&mut snapshot, &broad);
    }
    if found != changed.len() || found == 0 {
        return None;
    }
    let count = cur.num()?;
    if count > cur.remaining_len() / 8 {
        return None;
    }
    put(&mut snapshot, count);
    for _ in 0..count {
        let bytes = cur.blob()?;
        guid.mix(bytes);
        blob(&mut snapshot, bytes);
    }
    if !cur.is_done() {
        return None;
    }
    let guid = guid.finish();
    if guid_offset != usize::MAX {
        writes.push((guid_offset, guid.to_vec()));
        snapshot[32..48].copy_from_slice(&guid);
    }
    writes.sort_unstable_by_key(|w| w.0);
    for pair in writes.windows(2) {
        if pair[0].0.checked_add(pair[0].1.len())? > pair[1].0 {
            return None;
        }
    }
    Some(Plan {
        writes,
        pdb_patches,
        advanced,
        state_ranges,
        old_guid,
        guid,
        snapshot: seal(snapshot),
    })
}

pub fn finish_snapshot(mut snapshot: Vec<u8>, image: &[u8]) -> Vec<u8> {
    snapshot[48..64].copy_from_slice(&hash(image).to_le_bytes());
    seal(snapshot)
}

/// Resolve module-stream ranges through the checked MSF directory and verify
/// each predecessor before any image, PDB or cache mutation.
pub struct PdbPlan {
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
}
pub fn prepare_pdb(
    plan: &mut Plan,
    bytes: &[u8],
    page_size: Option<u32>,
    phase: &mut dyn FnMut(&str),
) -> Option<PdbPlan> {
    let reader = bald_pe_pdb::PatchReader::new(bytes)?;
    let guid = reader.guid_offset()?;
    if bytes.get(guid..guid.checked_add(16)?)? != plan.old_guid {
        return None;
    }
    let mut writes = vec![(guid, plan.guid.to_vec())];
    for patch in &plan.pdb_patches {
        let ranges = reader.ranges_from_end(patch.stream, patch.from_end, patch.bytes.len())?;
        let mut before = Vec::with_capacity(patch.bytes.len());
        let mut consumed = 0usize;
        for (offset, len) in ranges {
            before.extend_from_slice(bytes.get(offset..offset.checked_add(len)?)?);
            writes.push((
                offset,
                patch
                    .bytes
                    .get(consumed..consumed.checked_add(len)?)?
                    .to_vec(),
            ));
            consumed += len;
        }
        if hash(&before).to_le_bytes() != patch.before {
            return None;
        }
    }
    writes.sort_unstable_by_key(|w| w.0);
    for pair in writes.windows(2) {
        if pair[0].0.checked_add(pair[0].1.len())? > pair[1].0 {
            return None;
        }
    }
    if plan.advanced.iter().any(|c| c.has_pdb()) {
        let mut modified;
        let old = if plan.pdb_patches.is_empty() {
            bytes
        } else {
            modified = bytes.to_vec();
            for (at, bytes) in &writes {
                modified
                    .get_mut(*at..at.checked_add(bytes.len())?)?
                    .copy_from_slice(bytes);
            }
            &modified
        };
        let selected: Vec<_> = plan.advanced.iter().filter(|c| c.has_pdb()).collect();
        let objects: Vec<_> = selected
            .iter()
            .map(|c| Some(vec![CoffObject::parse(&c.name, &c.object).ok()?]))
            .collect::<Option<_>>()?;
        let changes: Vec<_> = selected
            .iter()
            .zip(&objects)
            .map(|(c, o)| c.module(o))
            .collect::<Option<_>>()?;
        let mut update =
            bald_pdb_incremental::incremental::prepare(old, plan.guid, &changes, page_size, phase)?;
        let mut replacements = Vec::new();
        let mut new_states: BTreeMap<_, _> = update.states.into_iter().collect();
        let graph_changed = !new_states.is_empty();
        for &(module, at, len) in &plan.state_ranges {
            if !graph_changed {
                break;
            }
            let encoded = plan.snapshot.get(at + 8..at.checked_add(len)?)?;
            let next = if let Some(state) = new_states.remove(&module) {
                advanced::with_state(encoded, state)?
            } else if let Some(repair) = &update.reindex {
                advanced::reindex_types(encoded, repair)?
            } else {
                advanced::retire_type_ownership(encoded)?
            };
            let mut replacement = Vec::new();
            blob(&mut replacement, &next);
            replacements.push((at, len, replacement));
        }
        if !new_states.is_empty() {
            return None;
        }
        replacements.sort_unstable_by_key(|r| r.0);
        for (at, len, bytes) in replacements.into_iter().rev() {
            plan.snapshot.splice(at..at + len, bytes);
        }
        if !plan.pdb_patches.is_empty() && !update.repacked {
            // Page-local updates were computed against the module edits above;
            // those disjoint module edits must also reach the original PDB.
            update.writes.extend(writes);
        }
        return Some(PdbPlan {
            len: update.len,
            writes: update.writes,
        });
    }
    Some(PdbPlan {
        writes,
        len: bytes.len(),
    })
}
