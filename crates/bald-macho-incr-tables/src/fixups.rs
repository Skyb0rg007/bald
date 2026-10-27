//! Re-chain the chained fixups of every page a patch touches: the image's
//! other pointers on those pages keep their encoding, the changed objects'
//! old ones go, and their new ones join the page's chain.

use crate::relocate::Fixup;
use bald_macho_chain_encoding::{
    DYLD_CHAINED_PTR_START_NONE, ImportRecordId, PreparedFixupKind, inline_bind_addend_fits, pack,
    pack_arm64e,
};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

const NEXT_SHIFT: u32 = 51;

/// Rewrite `blob`'s page starts and `overlay`'s pages so that every pointer
/// in `freed` (address ranges the changed objects held) leaves its page's
/// chain and every one of `fixups` joins it.
pub fn rechain(
    blob: &mut Vec<u8>,
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    freed: &[(u64, u64)],
    fixups: &[(u64, Fixup)],
    strengths: &FxHashMap<String, bool>,
) -> Result<(), String> {
    bald_macho_incr_chain_imports::set_strengths(blob, strengths)?;
    let base = image.base();
    let segments =
        bald_macho_incr_chain_pages::prepare(blob, image, fixups.iter().map(|(at, _)| *at))?;
    let mut previous_page = None;
    let mut page_of = |address| {
        if let Some((start, end, page)) = previous_page
            && start <= address
            && address < end
        {
            return Some(page);
        }
        let page = bald_macho_incr_chain_pages::page_of(&segments, base, address)?;
        let segment = &segments[page.0];
        let start = base
            .checked_add(segment.offset)?
            .checked_add(page.1.checked_mul(segment.page_size)?)?;
        let end = start.checked_add(segment.page_size)?;
        previous_page = Some((start, end, page));
        Some(page)
    };
    // One request per semantic import record, not one per pointer site.
    // A dense pointer array can contain millions of identical bindings.
    let mut requests = Vec::new();
    let mut request_index = FxHashMap::default();
    let mut binding_requests = Vec::new();
    for (address, fixup) in fixups {
        if let Fixup::Bind {
            name,
            ordinal,
            weak,
            addend,
            auth,
        } = fixup
        {
            let page = page_of(*address).ok_or("a bind lies outside chain starts")?;
            let inline = inline_bind_addend_fits(segments[page.0].arm64e, *auth, *addend);
            let record_addend = if inline { 0 } else { *addend };
            let key = (name.as_slice(), *ordinal, *weak, record_addend);
            let index = match request_index.entry(key) {
                std::collections::hash_map::Entry::Occupied(entry) => *entry.get(),
                std::collections::hash_map::Entry::Vacant(entry) => {
                    let index = u32::try_from(requests.len())
                        .map_err(|_| "too many chained import requests")?;
                    entry.insert(index);
                    requests.push(bald_macho_incr_chain_imports::Request {
                        name,
                        ordinal: *ordinal,
                        weak: *weak,
                        record_addend,
                    });
                    index
                }
            };
            binding_requests.push(index);
        }
    }
    let bindings = bald_macho_incr_chain_imports::extend(blob, &requests)?;
    let mut binding_requests = binding_requests.into_iter();
    let mut pages: BTreeMap<(usize, u64), Vec<(u64, u64)>> = BTreeMap::new();
    for &(start, end) in freed {
        let mut address = start;
        while address < end {
            let next = if let Some(page) = page_of(address) {
                pages.entry(page).or_default();
                let segment = &segments[page.0];
                base.checked_add(segment.offset)
                    .and_then(|at| (page.1 + 1).checked_mul(segment.page_size)?.checked_add(at))
            } else {
                (address / 0x1000 + 1).checked_mul(0x1000)
            };
            address = next
                .filter(|&next| next > address)
                .ok_or("fixup page address overflows")?;
        }
    }
    for (address, fixup) in fixups {
        let page = page_of(*address)
            .ok_or("a changed object's pointer is where the image has no fixups")?;
        let segment = &segments[page.0];
        let (kind, auth) = match fixup {
            Fixup::Rebase { target, auth } => {
                (PreparedFixupKind::Rebase { target: *target }, *auth)
            }
            Fixup::Bind { addend, auth, .. } => {
                let inline = inline_bind_addend_fits(segment.arm64e, *auth, *addend);
                let index = binding_requests
                    .next()
                    .ok_or("a bind has no import request")? as usize;
                let record = *bindings.get(index).ok_or("a bind has no import record")?;
                // Both formats the full link writes (DYLD_CHAINED_PTR_64_OFFSET
                // and ARM64E_USERLAND24) carry a 24-bit import ordinal.
                if record >= 1 << 24 {
                    return Err("too many chained imports for the pointer format".into());
                }
                (
                    PreparedFixupKind::Bind {
                        record: ImportRecordId::new(record),
                        addend: if inline { *addend } else { 0 },
                    },
                    *auth,
                )
            }
        };
        if !segment.arm64e && auth.is_some() {
            return Err("authenticated pointer requires arm64e chains".into());
        }
        let packed = if segment.arm64e {
            pack_arm64e(kind, auth, 0)
        } else {
            pack(kind, 0)
        }
        .map_err(|error| error.to_string())?;
        pages.entry(page).or_default().push((*address, packed));
    }
    let freed = bald_macho_incr_image::ranges::Ranges::new(freed);
    let freed_contains = |address: u64| freed.contains(address);
    for ((segment_index, page), added) in pages {
        let segment = &segments[segment_index];
        let stride = if segment.arm64e { 8 } else { 4 };
        let next_max = if segment.arm64e { 0x7ff } else { 0xfff };
        let next_mask = next_max << NEXT_SHIFT;
        let page_address = base + segment.offset + page * segment.page_size;
        // A zerofill page, which a freed range may reach, holds no pointers.
        let Some(file) = image.file_offset(page_address) else {
            if added.is_empty() {
                continue;
            }
            return Err("a fixup page lies outside the file".into());
        };
        let start_at = segment.starts + page as usize * 2;
        // The page's other pointers keep their value, without their link.
        // The chain is walked as the file holds it: a new atom in a freed
        // slot may already have overwritten a link.
        let mut entries: BTreeMap<u64, u64> = BTreeMap::new();
        for start in segment.chains(blob, page)? {
            let mut offset = u64::from(start?);
            if offset >= segment.page_size {
                return Err("chain start lies outside its page".into());
            }
            loop {
                let bytes = overlay
                    .read_original(file + offset, 8)
                    .ok_or("a fixup lies outside the file")?;
                let value = u64::from_le_bytes(bytes.try_into().unwrap_or_default());
                if !freed_contains(page_address + offset) {
                    entries.insert(offset, value & !next_mask);
                }
                let next = (value & next_mask) >> NEXT_SHIFT;
                if next == 0 {
                    break;
                }
                offset += next * stride;
                if offset >= segment.page_size {
                    return Err("a fixup chain leaves its page".into());
                }
            }
        }
        for (address, packed) in added {
            entries.insert(address - page_address, packed);
        }
        let offsets: Vec<u64> = entries.keys().copied().collect();
        for (index, &offset) in offsets.iter().enumerate() {
            let next = offsets
                .get(index + 1)
                .map_or(0, |&following| (following - offset) / stride);
            if offset % stride != 0 || next > next_max {
                return Err("a fixup chain cannot reach its next pointer".into());
            }
            let value = entries[&offset] | (next << NEXT_SHIFT);
            overlay
                .write(file + offset, &value.to_le_bytes())
                .ok_or("a fixup lies outside the file")?;
        }
        let start = offsets
            .first()
            .map_or(DYLD_CHAINED_PTR_START_NONE, |&offset| offset as u16);
        blob[start_at..start_at + 2].copy_from_slice(&start.to_le_bytes());
    }
    Ok(())
}
