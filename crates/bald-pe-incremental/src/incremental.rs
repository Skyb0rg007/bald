//! Checked COFF contribution snapshots. Direct C13 patches handle fixed ranges;
//! stable-layout replay also repairs changed modules and uniquely owned types.
//! Every path preserves resolution, layout and global symbol identities.
use bald_cache_codec::{Cursor, write_blob as blob, write_usize as put};
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_coff_types::{
    IMAGE_COMDAT_SELECT_ANY, IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA,
    IMAGE_SCN_MEM_DISCARDABLE,
};
use bald_pe_incremental_debug as advanced;
use bald_pe_write_plan::{GuidHash, coff_content_digest};
use bald_pe_write_prepare::Prepared;
use std::collections::BTreeMap;
const MAGIC: &[u8; 8] = b"BPEPTCH2";
fn hash(bytes: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot_with_seed(0, bytes)
}

// Map rows use raw contribution lengths; slot capacities are insufficient.
fn report_geometry(object: &CoffObject<'_>) -> [u8; 16] {
    let mut proof = Vec::new();
    for (i, section) in object.sections.iter().enumerate() {
        let name = object.section_name_at(i);
        if matches!(name, b".debug$S" | b".debug$T")
            && section.characteristics & IMAGE_SCN_MEM_DISCARDABLE != 0
        {
            continue;
        }
        blob(&mut proof, name);
        advanced::prove_section(&mut proof, section, section.size_of_raw_data as usize);
    }
    hash(&proof).to_le_bytes()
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
    /// The section's data CRC in the PDB, and where the DBI stream keeps
    /// it (`bald_pdb_dbi::crc_positions`; 0 for none).
    crc: u32,
    crc_at: [usize; 2],
}
struct DebugSlot {
    range: bald_pdb_model::C13Patch,
    digest: [u8; 16],
}
fn shape(object: &CoffObject<'_>, slots: &[Slot], debug: &[DebugSlot]) -> Option<[u8; 16]> {
    let mut proof = Vec::new();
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
    advanced::prove_header(&mut proof, object);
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
        advanced::prove_section(&mut proof, sh, size);
        let relocations = object.relocs(si);
        put(&mut proof, relocations.len());
        for reloc in relocations {
            put(&mut proof, reloc.virtual_address as usize);
            put(&mut proof, reloc.symbol.index());
            put(&mut proof, reloc.rtype as usize);
        }
    }
    // A section definition's length and checksum may change with a patched
    // slot or C13 range.
    advanced::prove_symbols(&mut proof, object, |section, aux| {
        if let Some(slot) = by_section.get(section).copied().flatten() {
            aux.get_mut(..4)?
                .copy_from_slice(&(slot.capacity as u32).to_le_bytes());
            aux.get_mut(8..12)?.fill(0);
        }
        if debug_sections.get(section).is_some_and(|r| !r.is_empty()) {
            aux.get_mut(8..12)?.fill(0);
        }
        Some(())
    })?;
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
    for n in [slot.crc as usize, slot.crc_at[0], slot.crc_at[1]] {
        put(out, n);
    }
}
/// What decides which of an archive's members a link selects, and what it
/// reads from members it has no object for: its symbol index (by member
/// name, which survives a rebuild that moves members), its short-import
/// records and its bitcode. Native members the link left out may change
/// freely as long as this does not.
pub fn archive_digest(data: &[u8]) -> Option<[u8; 16]> {
    archive_digest_of(&bald_coff_archive::Archive::parse(data).ok()?)
}

/// `archive_digest` of an archive already parsed.
pub fn archive_digest_of(archive: &bald_coff_archive::Archive<'_>) -> Option<[u8; 16]> {
    let has_objects = archive
        .members
        .iter()
        .any(|(_, member)| matches!(member, bald_coff_archive::Member::Coff(_)));
    if archive.index.is_empty() && has_objects {
        return None;
    }
    let mut proof = Vec::new();
    for &(symbol, offset) in &archive.index {
        blob(&mut proof, symbol);
        let at = archive
            .members
            .binary_search_by_key(&offset, |(offset, _)| *offset)
            .ok()?;
        match archive.names[at].as_ref() {
            // Members sharing a name are known only by their offset.
            "" => {
                put(&mut proof, usize::MAX);
                put(&mut proof, offset as usize);
            }
            name => blob(&mut proof, name.as_bytes()),
        }
    }
    // A link reads every import record, and LTO consumes bitcode members
    // without leaving an object a patch could compare.
    for (_, member) in &archive.members {
        match member {
            bald_coff_archive::Member::Import(body) => blob(&mut proof, body),
            // Rust's lib.rmeta is neither: no link reads it.
            bald_coff_archive::Member::Coff(body)
                if body.starts_with(b"BC\xC0\xDE")
                    || body.starts_with(&[0xDE, 0xC0, 0x17, 0x0B]) =>
            {
                blob(&mut proof, body);
            }
            _ => {}
        }
    }
    Some(hash(&proof).to_le_bytes())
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
    archives: &[(String, [u8; 16])],
    symbols: &crate::symbols::Symbols<'_>,
    imports_at: &crate::symbols::ImportAddresses,
    numbers: &[u16],
    options: &bald_pe_write_plan::PeOptions,
    states: &[Vec<u8>],
    crcs: &[Vec<(usize, u32, [usize; 2])>],
) -> Vec<u8> {
    use rayon::prelude::*;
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
    // A GUID `--build-id` fixed stays as it is across relinks, in the image
    // and the PDB.
    put(&mut out, usize::from(options.build_id_guid.is_some()));
    put(&mut out, archives.len());
    for (path, digest) in archives {
        blob(&mut out, path.as_bytes());
        out.extend_from_slice(digest);
    }
    put(&mut out, objects.len());
    let records: Vec<Vec<u8>> = objects
        .par_iter()
        .enumerate()
        .map(|(oi, object)| {
            let mut out = Vec::new();
            record_object(
                &mut out,
                oi,
                object,
                prepared,
                image,
                protected,
                debug_ranges,
                inputs,
                symbols,
                imports_at,
                numbers,
                options,
                states,
                crcs.get(oi).map_or(&[], Vec::as_slice),
            );
            out
        })
        .collect();
    out.reserve(records.iter().map(Vec::len).sum::<usize>());
    for record in records {
        out.extend_from_slice(&record);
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

#[expect(clippy::too_many_arguments)]
fn record_object(
    out: &mut Vec<u8>,
    oi: usize,
    object: &CoffObject<'_>,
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
    crcs: &[(usize, u32, [usize; 2])],
) {
    blob(out, object.name.as_bytes());
    let digest = prepared
        .debug_plan
        .as_ref()
        .and_then(|plan| plan.object_digests.get(oi).copied());
    out.extend_from_slice(&digest.unwrap_or_else(|| coff_content_digest(object)));
    out.extend_from_slice(&report_geometry(object));
    if inputs.is_some_and(|inputs| !inputs.contains(&object.name)) {
        // Keep its GUID digest, but no contribution proof: no changed input
        // can name this object.
        out.extend_from_slice(&[0; 16]);
        put(out, 0);
        put(out, 0);
        blob(out, &[]);
        return;
    }
    let mut slots = Vec::new();
    for (si, sh) in object.sections.iter().enumerate() {
        let placement = prepared.placements[oi][si];
        if matches!(prepared.comdats[oi][si], Some(bald_pe_comdat::Comdat::Leader { selection, .. }) if selection != IMAGE_COMDAT_SELECT_ANY)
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
            || sh.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0
        {
            continue;
        }
        let len = sh.size_of_raw_data as usize;
        let mut windows: Vec<_> = object
            .relocs(si)
            .map(|r| {
                let at = r.virtual_address as usize;
                advanced::relocation_window(object.header.machine, r.rtype, at, len)
            })
            .collect();
        let output = (prepared.outsecs[placement.out.index()].file_off + placement.off) as usize;
        if output.checked_add(len).is_none_or(|end| end > image.len()) {
            continue;
        }
        if let Some(at) = protected {
            let end = at.saturating_add(4);
            if at < output + len && end > output {
                windows.push((at.saturating_sub(output), end.min(output + len) - output));
            }
        }
        let (crc, crc_at) = crcs
            .iter()
            .find(|c| c.0 == si)
            .map_or((0, [0; 2]), |&(_, crc, at)| (crc, at));
        slots.push(Slot {
            crc,
            crc_at,
            section: si,
            output,
            len,
            capacity: bald_pe_write_plan::incremental_slot(object, si) as usize,
            fill: if prepared.outsecs[placement.out.index()].chars & IMAGE_SCN_CNT_CODE == 0 {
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
    put(out, slots.len());
    for slot in slots {
        write_slot(out, &slot);
    }
    write_debug(out, &debug);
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
    blob(out, &broad);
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
    old_guid: [u8; 16],
    guid: [u8; 16],
    pub snapshot: Vec<u8>,
}
/// Why a patch cannot apply, and the objects it found changed: the full
/// link that follows should record those in detail.
pub struct Miss {
    pub kind: bald_relink_reason::Kind,
    pub reason: String,
    pub changed: Vec<String>,
}

impl From<String> for Miss {
    fn from(reason: String) -> Self {
        Miss {
            kind: bald_relink_reason::Kind::Proof,
            reason,
            changed: Vec::new(),
        }
    }
}

impl From<&str> for Miss {
    fn from(reason: &str) -> Self {
        reason.to_owned().into()
    }
}

/// Plan a patch of `image` for the `changed` inputs, or say why it must link in full.
pub fn prepare<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    image: &[u8],
) -> Result<Plan, Miss> {
    prepare_impl(encoded, changed, image, false)
}

/// Plan only edits that preserve every input contribution and reported symbol.
pub fn prepare_fixed_geometry<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    image: &[u8],
) -> Result<Plan, Miss> {
    prepare_impl(encoded, changed, image, true)
}

fn prepare_impl<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    image: &[u8],
    fixed_geometry: bool,
) -> Result<Plan, Miss> {
    let mut touched = Vec::new();
    prepare_recorded(encoded, changed, image, fixed_geometry, &mut touched).map_err(|reason| Miss {
        kind: bald_relink_reason::Kind::Proof,
        reason,
        changed: touched,
    })
}

fn prepare_recorded<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    image: &[u8],
    fixed_geometry: bool,
    touched: &mut Vec<String>,
) -> Result<Plan, String> {
    const CORRUPT: &str = "the patch snapshot is unreadable";
    if encoded.get(..8) != Some(MAGIC)
        || encoded.get(8..24)
            != encoded
                .get(24..)
                .map(|b| hash(b).to_le_bytes().to_vec())
                .as_deref()
    {
        return Err(CORRUPT.into());
    }
    let mut cur = Cursor::new(&encoded[24..]);
    let guid_offset = cur.num().ok_or(CORRUPT)?;
    let old_guid = cur.array::<16>().ok_or(CORRUPT)?;
    if guid_offset != usize::MAX
        && guid_offset
            .checked_add(16)
            .and_then(|end| image.get(guid_offset..end))
            != Some(&old_guid[..])
    {
        return Err("the output's debug GUID differs from the snapshot".into());
    }
    let image_hash = cur.array::<16>().ok_or(CORRUPT)?;
    if image_hash != hash(image).to_le_bytes() {
        return Err("the output changed since the last link".into());
    }
    let fixed_guid = cur.flag().ok_or(CORRUPT)?;
    let mut snapshot = MAGIC.to_vec();
    snapshot.extend_from_slice(&[0; 16]);
    put(&mut snapshot, guid_offset);
    snapshot.extend_from_slice(&old_guid);
    snapshot.extend_from_slice(&image_hash);
    put(&mut snapshot, usize::from(fixed_guid));
    // A changed archive contributes its changed members, by object name, if
    // it still selects the same members.
    let archive_count = cur.count(24).ok_or(CORRUPT)?;
    put(&mut snapshot, archive_count);
    let mut objects: BTreeMap<String, &[u8]> = BTreeMap::new();
    let mut rebuilt = Vec::new();
    for _ in 0..archive_count {
        let path = cur
            .blob()
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or(CORRUPT)?;
        let digest = cur.array::<16>().ok_or(CORRUPT)?;
        blob(&mut snapshot, path.as_bytes());
        snapshot.extend_from_slice(&digest);
        let Some(data) = changed.get(path) else {
            continue;
        };
        let data = data.as_ref();
        if digest == [0; 16] || archive_digest(data) != Some(digest) {
            return Err(format!("{path} may now select different members"));
        }
        let archive = bald_coff_archive::Archive::parse(data).map_err(|_| CORRUPT)?;
        for ((_, member), name) in archive.members.iter().zip(&archive.names) {
            if let bald_coff_archive::Member::Coff(body) = member
                && !name.is_empty()
            {
                objects.insert(format!("{path}({name})"), body);
            }
        }
        rebuilt.push(path);
    }
    for (path, data) in changed {
        if !rebuilt.contains(&path.as_str()) {
            objects.insert(path.clone(), data.as_ref());
        }
    }
    let count = cur.count(80).ok_or(CORRUPT)?;
    put(&mut snapshot, count);
    let mut guid = GuidHash::new();
    let mut writes = Vec::new();
    let mut pdb_patches = Vec::new();
    let mut advanced = Vec::new();
    let mut state_ranges = Vec::new();
    let mut seen = rustc_hash::FxHashSet::default();
    // A changed object the last link did not record in detail.
    let mut cold = None;
    // The leading objects of the command line's directives have no PDB
    // module: object `oi`'s is the PDB's object module `oi - hidden`.
    let mut hidden = 0;
    for oi in 0..count {
        let name = cur
            .blob()
            .and_then(|b| std::str::from_utf8(b).ok())
            .ok_or(CORRUPT)?;
        seen.insert(name);
        if hidden == oi && bald_pe_write_types::pdb_hidden_objects([name]) == 1 {
            hidden += 1;
        }
        let module = oi.checked_sub(hidden).unwrap_or(usize::MAX);
        let mut digest = cur.array::<16>().ok_or(CORRUPT)?;
        let mut geometry = cur.array::<16>().ok_or(CORRUPT)?;
        let mut fingerprint = cur.array::<16>().ok_or(CORRUPT)?;
        let n = cur.count(48).ok_or(CORRUPT)?;
        let mut slots = Vec::with_capacity(n);
        for _ in 0..n {
            let section = cur.num().ok_or(CORRUPT)?;
            let output = cur.num().ok_or(CORRUPT)?;
            let len = cur.num().ok_or(CORRUPT)?;
            let capacity = cur.num().ok_or(CORRUPT)?;
            let fill = cur
                .num()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(CORRUPT)?;
            if len > capacity
                || !matches!(fill, 0 | 0xcccc_cccc | 0xd420_0020)
                || output
                    .checked_add(capacity)
                    .is_none_or(|end| end > image.len())
            {
                return Err(CORRUPT.into());
            }
            let windows = cur.ranges(len).ok_or(CORRUPT)?;
            let crc = cur
                .num()
                .and_then(|n| u32::try_from(n).ok())
                .ok_or(CORRUPT)?;
            let crc_at = [cur.num().ok_or(CORRUPT)?, cur.num().ok_or(CORRUPT)?];
            slots.push(Slot {
                section,
                output,
                len,
                capacity,
                fill,
                windows,
                crc,
                crc_at,
            });
        }
        let nd = cur.count(48).ok_or(CORRUPT)?;
        let mut debug = Vec::with_capacity(nd);
        for _ in 0..nd {
            let range = bald_pdb_model::C13Patch {
                section: cur.num().ok_or(CORRUPT)?,
                input: cur.num().ok_or(CORRUPT)?,
                c13: cur.num().ok_or(CORRUPT)?,
                len: cur.num().ok_or(CORRUPT)?,
            };
            if range.len == 0 || range.len.checked_add(4).is_none_or(|n| range.c13 < n) {
                return Err(CORRUPT.into());
            }
            debug.push(DebugSlot {
                range,
                digest: cur.array::<16>().ok_or(CORRUPT)?,
            });
        }
        let mut broad = cur.blob().ok_or(CORRUPT)?.to_vec();
        let member_of = rebuilt.iter().find(|archive| {
            name.strip_prefix(**archive)
                .is_some_and(|member| member.starts_with('('))
        });
        let data = objects.get(name);
        if let Some(archive) = member_of
            && data.is_none()
        {
            return Err(format!(
                "{name} is no longer a uniquely named member of {archive}"
            ));
        }
        let object = data
            .map(|data| {
                CoffObject::parse(name, data)
                    .map_err(|_| format!("{name} no longer parses as a COFF object"))
            })
            .transpose()?
            .filter(|object| coff_content_digest(object) != digest);
        if let Some(object) = object {
            if module == usize::MAX {
                return Err(format!("{name} is one of the linker's own objects"));
            }
            digest = coff_content_digest(&object);
            touched.push(name.to_owned());
            let next_geometry = report_geometry(&object);
            if fixed_geometry && next_geometry != geometry {
                return Err(format!(
                    "{name}: a map or base file needs unchanged contribution geometry"
                ));
            }
            geometry = next_geometry;
            if fingerprint == [0; 16] && broad.is_empty() {
                cold.get_or_insert(name);
            } else if fingerprint == [0; 16]
                || shape(&object, &slots, &debug) != Some(fingerprint)
                || (guid_offset != usize::MAX
                    && slots.iter().any(|s| {
                        object
                            .sections
                            .get(s.section)
                            .is_none_or(|h| h.size_of_raw_data as usize != s.len)
                    }))
            {
                let patch = advanced::prepare(module, &object, &broad, image)
                    .map_err(|why| format!("{name}: {why}"))?;
                writes.extend(patch.writes);
                broad = patch.encoded;
                advanced.push(patch.change);
                // The old direct C13 mapping no longer describes this module.
                fingerprint = [0; 16];
            } else {
                let unreadable = || format!("{name}: a recorded section is out of range");
                for slot in &mut debug {
                    let range = &slot.range;
                    let data = object
                        .section_data(object.sections.get(range.section).ok_or_else(unreadable)?);
                    let bytes = range
                        .input
                        .checked_add(range.len)
                        .and_then(|end| data.get(range.input..end))
                        .ok_or_else(unreadable)?;
                    let next = hash(bytes).to_le_bytes();
                    if next != slot.digest {
                        pdb_patches.push(PdbPatch {
                            stream: 7 + module,
                            from_end: range.c13,
                            bytes: bytes.to_vec(),
                            before: slot.digest,
                        });
                        slot.digest = next;
                    }
                }
                for slot in &mut slots {
                    let mut bytes = object
                        .section_data(object.sections.get(slot.section).ok_or_else(unreadable)?)
                        .to_vec();
                    if guid_offset != usize::MAX && bytes.len() != slot.len {
                        return Err(format!("{name}: a section changed size"));
                    }
                    slot.len = bytes.len();
                    let length = bytes.len();
                    bytes.resize(slot.capacity, 0);
                    for (i, byte) in bytes.iter_mut().enumerate().skip(length) {
                        *byte = slot.fill.to_le_bytes()[(slot.output + i) % 4];
                    }
                    for &(a, b) in &slot.windows {
                        bytes
                            .get_mut(a..b)
                            .zip(image.get(slot.output + a..slot.output + b))
                            .ok_or_else(unreadable)
                            .map(|(to, from)| to.copy_from_slice(from))?;
                    }
                    writes.push((slot.output, bytes));
                    // The section's contribution keeps its bytes' CRC.
                    if slot.crc_at != [0; 2] {
                        let header = &object.sections[slot.section];
                        let crc = bald_pdb_model::data_crc(
                            object.data,
                            header.pointer_to_raw_data,
                            header.size_of_raw_data,
                        );
                        if crc != slot.crc {
                            for &from_end in slot.crc_at.iter().filter(|&&at| at != 0) {
                                pdb_patches.push(PdbPatch {
                                    stream: 3,
                                    from_end,
                                    bytes: crc.to_le_bytes().to_vec(),
                                    before: hash(&slot.crc.to_le_bytes()).to_le_bytes(),
                                });
                            }
                            slot.crc = crc;
                        }
                    }
                }
            }
        }
        guid.mix(&digest);
        blob(&mut snapshot, name.as_bytes());
        snapshot.extend_from_slice(&digest);
        snapshot.extend_from_slice(&geometry);
        snapshot.extend_from_slice(&fingerprint);
        put(&mut snapshot, n);
        for slot in slots {
            write_slot(&mut snapshot, &slot);
        }
        write_debug(&mut snapshot, &debug);
        if !broad.is_empty() {
            state_ranges.push((module, snapshot.len(), broad.len() + 8));
        }
        blob(&mut snapshot, &broad);
    }
    if let Some(name) = cold {
        return Err(format!(
            "{name} has no patch record yet; this link records it"
        ));
    }
    if let Some(path) = changed
        .keys()
        .find(|path| !seen.contains(path.as_str()) && !rebuilt.contains(&path.as_str()))
    {
        return Err(format!(
            "{path} is not an object or archive of the last link"
        ));
    }
    let count = cur.count(8).ok_or(CORRUPT)?;
    put(&mut snapshot, count);
    for _ in 0..count {
        let bytes = cur.blob().ok_or(CORRUPT)?;
        guid.mix(bytes);
        blob(&mut snapshot, bytes);
    }
    if !cur.is_done() {
        return Err(CORRUPT.into());
    }
    let guid = if fixed_guid { old_guid } else { guid.finish() };
    if guid_offset != usize::MAX && !fixed_guid {
        writes.push((guid_offset, guid.to_vec()));
        snapshot[32..48].copy_from_slice(&guid);
    }
    sort_disjoint(&mut writes).ok_or("two patched contributions overlap")?;
    Ok(Plan {
        writes,
        pdb_patches,
        advanced,
        state_ranges,
        old_guid,
        guid,
        snapshot: seal(snapshot),
    })
}

/// Sort `writes` by offset, rejecting any that overlap.
fn sort_disjoint(writes: &mut [(usize, Vec<u8>)]) -> Option<()> {
    writes.sort_unstable_by_key(|w| w.0);
    for pair in writes.windows(2) {
        if pair[0].0.checked_add(pair[0].1.len())? > pair[1].0 {
            return None;
        }
    }
    Some(())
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
/// Plan the PDB's update, or say why it must be rebuilt.
pub fn prepare_pdb(
    plan: &mut Plan,
    bytes: &[u8],
    page_size: Option<u32>,
    phase: &mut dyn FnMut(&str),
) -> Result<PdbPlan, String> {
    let mut why = None;
    prepare_pdb_recorded(plan, bytes, page_size, phase, &mut why).ok_or_else(|| {
        why.map_or_else(
            || "the PDB does not match the patch snapshot".into(),
            |why| format!("the PDB update is outside the recorded proof: {why}"),
        )
    })
}

fn prepare_pdb_recorded(
    plan: &mut Plan,
    bytes: &[u8],
    page_size: Option<u32>,
    phase: &mut dyn FnMut(&str),
    why: &mut Option<String>,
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
    sort_disjoint(&mut writes)?;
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
        let mut update = bald_pdb_incremental::incremental::prepare(
            old,
            plan.guid,
            &changes,
            None,
            page_size,
            Default::default(),
            phase,
        )
        .map_err(|error| *why = Some(error))
        .ok()?;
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
            // those disjoint module edits must also reach the original PDB,
            // ahead of a header switch, which stays last.
            update.writes.splice(0..0, writes);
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

impl From<bald_relink_reason::Decline> for Miss {
    fn from(reason: bald_relink_reason::Decline) -> Self {
        Self {
            kind: reason.kind,
            reason: reason.detail,
            changed: Vec::new(),
        }
    }
}
