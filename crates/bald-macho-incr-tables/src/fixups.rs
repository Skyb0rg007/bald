//! Re-chain the chained fixups of every page a patch touches: the image's
//! other pointers on those pages keep their encoding, the changed objects'
//! old ones go, and their new ones join the page's chain.

use crate::relocate::Fixup;
use bald_macho_chain_encoding::{
    DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_START_NONE, ImportRecordId, PreparedFixupKind,
    pack,
};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use rustc_hash::FxHashMap;
use std::collections::BTreeMap;

const NEXT_SHIFT: u32 = 51;
const NEXT_MASK: u64 = 0xFFF << NEXT_SHIFT;
const STRIDE: u64 = 4;

fn u16_at(bytes: &[u8], at: usize) -> Option<u16> {
    Some(u16::from_le_bytes(bytes.get(at..at + 2)?.try_into().ok()?))
}

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at + 4)?.try_into().ok()?))
}

fn u64_at(bytes: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(bytes.get(at..at + 8)?.try_into().ok()?))
}

/// One segment's chain starts: where its `page_start` array is in the blob.
struct SegmentStarts {
    /// The segment's offset from the image base.
    offset: u64,
    page_size: u64,
    page_count: usize,
    /// Blob offset of `page_start[0]`.
    starts: usize,
}

/// Rewrite `blob`'s page starts and `overlay`'s pages so that every pointer
/// in `freed` (address ranges the changed objects held) leaves its page's
/// chain and every one of `fixups` joins it.
pub fn rechain(
    blob: &mut Vec<u8>,
    image: &OutputImage,
    overlay: &mut Overlay<'_>,
    freed: &[(u64, u64)],
    fixups: &[(u64, Fixup)],
) -> Result<(), String> {
    let base = image.base();
    let starts_offset = u32_at(blob, 4).ok_or("bad chained fixups")? as usize;
    let imports_offset = u32_at(blob, 8).ok_or("bad chained fixups")? as usize;
    let symbols_offset = u32_at(blob, 12).ok_or("bad chained fixups")? as usize;
    let import_count = u32_at(blob, 16).ok_or("bad chained fixups")? as usize;
    let import_format = u32_at(blob, 20).ok_or("bad chained fixups")?;
    let segment_count = u32_at(blob, starts_offset).ok_or("bad chained fixups")? as usize;
    let mut segments = Vec::new();
    for index in 0..segment_count {
        let info =
            u32_at(blob, starts_offset + 4 + index * 4).ok_or("bad chained fixups")? as usize;
        if info == 0 {
            continue;
        }
        let at = starts_offset + info;
        if u16_at(blob, at + 6) != Some(DYLD_CHAINED_PTR_64_OFFSET) {
            return Err("the image's fixups are not 64-bit offset chains".into());
        }
        segments.push(SegmentStarts {
            page_size: u64::from(u16_at(blob, at + 4).ok_or("bad chained fixups")?),
            offset: u64_at(blob, at + 8).ok_or("bad chained fixups")?,
            page_count: usize::from(u16_at(blob, at + 20).ok_or("bad chained fixups")?),
            starts: at + 22,
        });
    }
    // Import records by name, for the inline-addend formats bald writes.
    if import_format != bald_macho_chain_encoding::DYLD_CHAINED_IMPORT {
        return Err("the image's imports carry out-of-line addends".into());
    }
    let mut records: FxHashMap<&[u8], u32> = FxHashMap::default();
    for index in 0..import_count {
        let record = u32_at(blob, imports_offset + index * 4).ok_or("bad chained imports")?;
        let name_at = symbols_offset + (record >> 9) as usize;
        let name = blob.get(name_at..).ok_or("bad chained imports")?;
        let name = &name[..name
            .iter()
            .position(|&byte| byte == 0)
            .unwrap_or(name.len())];
        records.entry(name).or_insert(index as u32);
    }
    let mut records: FxHashMap<Vec<u8>, u32> = records
        .into_iter()
        .map(|(name, index)| (name.to_vec(), index))
        .collect();
    if !(starts_offset < imports_offset && imports_offset <= symbols_offset) {
        return Err("the chained fixups are laid out unusually".into());
    }
    // A new import gets a record and a name.
    let mut added: Vec<u32> = Vec::new();
    let mut names: Vec<u8> = Vec::new();
    let names_at = blob.len() - symbols_offset;
    for (_, fixup) in fixups {
        if let Fixup::Bind {
            name,
            ordinal,
            weak,
            ..
        } = fixup
            && !records.contains_key(name)
        {
            let offset = names_at + names.len();
            if offset >= 1 << 23 || !(1..=0xff).contains(ordinal) {
                return Err("a new import cannot be recorded".into());
            }
            records.insert(name.clone(), (import_count + added.len()) as u32);
            added.push(*ordinal as u32 | (u32::from(*weak) << 8) | ((offset as u32) << 9));
            names.extend_from_slice(name);
            names.push(0);
        }
    }
    if !added.is_empty() {
        let records_end = imports_offset + import_count * 4;
        let grown = added.len() * 4;
        let bytes: Vec<u8> = added
            .iter()
            .flat_map(|record| record.to_le_bytes())
            .collect();
        blob.splice(records_end..records_end, bytes);
        blob.extend_from_slice(&names);
        blob.resize(blob.len().next_multiple_of(8), 0);
        let symbols = (symbols_offset + grown) as u32;
        blob[12..16].copy_from_slice(&symbols.to_le_bytes());
        let count = (import_count + added.len()) as u32;
        blob[16..20].copy_from_slice(&count.to_le_bytes());
    }

    // The pages to re-chain, by (segment, page).
    let page_of = |address: u64| -> Option<(usize, u64)> {
        let offset = address.checked_sub(base)?;
        (segments.iter().enumerate()).find_map(|(index, segment)| {
            let page = offset.checked_sub(segment.offset)? / segment.page_size;
            ((page as usize) < segment.page_count).then_some((index, page))
        })
    };
    let mut pages: BTreeMap<(usize, u64), Vec<(u64, u64)>> = BTreeMap::new();
    for &(start, end) in freed {
        let mut address = start;
        while address < end {
            if let Some(page) = page_of(address) {
                pages.entry(page).or_default();
            }
            address = (address / 0x1000 + 1) * 0x1000;
        }
    }
    for (address, fixup) in fixups {
        let page = page_of(*address)
            .ok_or("a changed object's pointer is where the image has no fixups")?;
        let packed = match fixup {
            Fixup::Rebase { target } => {
                // 36 bits of target, and the top byte a pointer may carry as
                // a tag (libc++ marks non-unique type names so); nothing
                // between.
                if (*target >> 36) & 0xF_FFFF != 0 {
                    return Err("a rebase target is out of reach".into());
                }
                pack(PreparedFixupKind::Rebase { target: *target }, 0)
            }
            Fixup::Bind { weak: true, .. } => {
                return Err("a changed object weakly imports a symbol".into());
            }
            Fixup::Bind { name, addend, .. } => {
                let record = *records.get(name).ok_or("an import has no record")?;
                if !(0..=0xff).contains(addend) {
                    return Err("a changed object binds with a large addend".into());
                }
                pack(
                    PreparedFixupKind::Bind {
                        record: ImportRecordId::new(record),
                        addend: *addend,
                    },
                    0,
                )
            }
        };
        pages.entry(page).or_default().push((*address, packed));
    }
    let freed = bald_macho_incr_image::ranges::Ranges::new(freed);
    let freed_contains = |address: u64| freed.contains(address);
    for ((segment_index, page), added) in pages {
        let segment = &segments[segment_index];
        let page_address = base + segment.offset + page * segment.page_size;
        // A zerofill page, which a freed range may reach, holds no pointers.
        let Some(file) = image.file_offset(page_address) else {
            if added.is_empty() {
                continue;
            }
            return Err("a fixup page lies outside the file".into());
        };
        let start_at = segment.starts + page as usize * 2;
        let start = u16_at(blob, start_at).ok_or("bad chained fixups")?;
        // The page's other pointers keep their value, without their link.
        // The chain is walked as the file holds it: a new atom in a freed
        // slot may already have overwritten a link.
        let mut entries: BTreeMap<u64, u64> = BTreeMap::new();
        if start != DYLD_CHAINED_PTR_START_NONE {
            if start & bald_macho_chain_encoding::DYLD_CHAINED_PTR_START_MULTI != 0 {
                return Err("the image has a multi-chain page".into());
            }
            let mut offset = u64::from(start);
            loop {
                let bytes = overlay
                    .read_original(file + offset, 8)
                    .ok_or("a fixup lies outside the file")?;
                let value = u64::from_le_bytes(bytes.try_into().unwrap_or_default());
                if !freed_contains(page_address + offset) {
                    entries.insert(offset, value & !NEXT_MASK);
                }
                let next = (value & NEXT_MASK) >> NEXT_SHIFT;
                if next == 0 {
                    break;
                }
                offset += next * STRIDE;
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
                .map_or(0, |&following| (following - offset) / STRIDE);
            if offset % STRIDE != 0 || next > 0xFFF {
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
