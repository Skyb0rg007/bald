//! `LC_DYLD_CHAINED_FIXUPS`, the modern replacement for the `LC_DYLD_INFO`
//! rebase/bind opcode streams.
//!
//! The classic scheme ships a bytecode program in __LINKEDIT telling dyld
//! where to write. Chained fixups instead put the information **in the data
//! itself**: every fixed-up pointer slot holds a packed record carrying either
//! a rebase target or an import ordinal, plus a `next` field giving the
//! distance to the following fixup in the same page. dyld walks one chain per
//! page. __LINKEDIT then only has to say where each chain starts.
//!
//! Layout of the blob (all offsets relative to its own start):
//!
//! ```text
//!   dyld_chained_fixups_header
//!   dyld_chained_starts_in_image      { seg_count, seg_info_offset[seg_count] }
//!     dyld_chained_starts_in_segment  { .., page_size, pointer_format, .., page_start[] }
//!   dyld_chained_import[]             { lib_ordinal:8, weak:1, name_offset:23 }
//!   symbol strings
//! ```
//!
//! Verified field-by-field against an `ld64` binary: header
//! `version=0, import_fmt=1, sym_fmt=0`, `pointer_format=6`
//! (`DYLD_CHAINED_PTR_64_OFFSET`), `page_size=0x4000` on arm64, and a
//! `seg_info_offset` of 0 for segments with no fixups.

use rustc_hash::FxHashMap;
use std::collections::hash_map::Entry;

use bald_macho_chain_encoding::{
    DYLD_CHAINED_IMPORT, DYLD_CHAINED_IMPORT_ADDEND, DYLD_CHAINED_IMPORT_ADDEND64, DYLD_CHAINED_PTR_64_OFFSET,
    DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_START_MULTI, DYLD_CHAINED_PTR_START_NONE, DiagnosticResult,
    Fixup, FixupKind, Import, ImportId, ImportRecordId, PreparedFixupKind, SegmentSpan, inline_bind_addend_fits,
    invariant, ordinal8_bits, ordinal16_bits, pack, pack_arm64e, unsupported,
};

/// Write the chain into the image and build the __LINKEDIT blob.
///
/// `image` is the whole output; each fixup's slot is overwritten with its
/// packed record, so this must run AFTER every other writer has had its say —
/// the packed value replaces whatever address was there.
///
/// Returns the blob for `LC_DYLD_CHAINED_FIXUPS`.
pub fn build(
    image: &mut [u8],
    segments: &[SegmentSpan],
    fixups: &mut [Fixup],
    imports: &[Import],
    page_size: u64,
    // arm64e needs its own pointer format and packing; everything else uses
    // DYLD_CHAINED_PTR_64_OFFSET.
    arm64e: bool,
) -> DiagnosticResult<Vec<u8>> {
    build_impl::<false>(image, segments, fixups, imports, page_size, arm64e, 0)
}

/// Encode chains for a deployment target. Older formats hold absolute
/// unauthenticated targets; authenticated arm64e targets remain offsets.
pub fn build_for_target(
    image: &mut [u8],
    segments: &[SegmentSpan],
    fixups: &mut [Fixup],
    imports: &[Import],
    page_size: u64,
    arm64e: bool,
    absolute_base: Option<u64>,
) -> DiagnosticResult<Vec<u8>> {
    match absolute_base {
        Some(base) => build_impl::<true>(image, segments, fixups, imports, page_size, arm64e, base),
        None => build(image, segments, fixups, imports, page_size, arm64e),
    }
}
fn build_impl<const ABSOLUTE: bool>(
    image: &mut [u8],
    segments: &[SegmentSpan],
    fixups: &mut [Fixup],
    imports: &[Import],
    page_size: u64,
    arm64e: bool,
    image_base: u64,
) -> DiagnosticResult<Vec<u8>> {
    if page_size == 0 {
        return Err(invariant("chained-fixup page size must be nonzero"));
    }
    let encoded_page_size = u16::try_from(page_size)
        .map_err(|_| unsupported(format!("chained-fixup page size {page_size:#x} exceeds u16")))?;

    for seg in segments {
        seg.offset.checked_add(seg.size).ok_or_else(|| {
            invariant(format!("chained-fixup segment {:#x}+{:#x} overflows its address range", seg.offset, seg.size))
        })?;
    }
    let mut segment_order: Vec<usize> = (0..segments.len()).collect();
    segment_order.sort_by_key(|&index| (segments[index].offset, index));
    fixups.sort_by_key(|f| f.offset);
    let mut previous_end = None;
    for &index in &segment_order {
        let segment = &segments[index];
        if segment.size == 0 {
            continue;
        }
        let segment_end = segment.offset + segment.size;
        if let Some(earlier_end) = previous_end
            && segment.offset < earlier_end
        {
            // __PAGEZERO and __TEXT can intentionally overlap in this
            // image-relative coordinate system. That is harmless when the
            // overlap contains no fixup; a fixup there would have two owners
            // and therefore two incompatible segment ordinals.
            let overlap_end = earlier_end.min(segment_end);
            let first = fixups.partition_point(|fixup| fixup.offset < segment.offset);
            if fixups.get(first).is_some_and(|fixup| fixup.offset < overlap_end) {
                return Err(invariant(format!(
                    "fixup at {:#x} belongs to overlapping segment spans",
                    fixups[first].offset
                )));
            }
        }
        previous_end = Some(previous_end.map_or(segment_end, |end| end.max(segment_end)));
    }

    // The pointer record has only a small inline addend field (8 unsigned
    // bits for PTR_64, 19 signed bits for an unauthenticated arm64e bind, and
    // none for an authenticated bind). Larger values live in the IMPORT
    // record instead. Since that record's addend applies to every pointer
    // naming it, one symbol used at +300 and -8 needs two import records.
    let mut import_records: Vec<(ImportId, i64)> = Vec::new();
    let mut import_record_index: FxHashMap<(ImportId, i64), ImportRecordId> = FxHashMap::default();
    // Each bind fixup's record, by its index in the sorted fixups.
    let mut bind_records: Vec<Option<ImportRecordId>> = vec![None; fixups.len()];
    for (fixup, bind_record) in fixups.iter().zip(&mut bind_records) {
        let FixupKind::Bind { import, addend } = fixup.kind else {
            continue;
        };
        if import.index() >= imports.len() {
            return Err(invariant(format!(
                "chained bind names import {}, but only {} imports exist",
                import.index(),
                imports.len()
            )));
        }
        let inline = inline_bind_addend_fits(arm64e, fixup.auth, addend);
        let record_addend = if inline { 0 } else { addend };
        let key = (import, record_addend);
        let record = match import_record_index.entry(key) {
            Entry::Occupied(entry) => *entry.get(),
            Entry::Vacant(entry) => {
                // Both formats' bind records have a 24-bit ordinal.
                let import_limit = 1 << 24;
                if import_records.len() >= import_limit {
                    return Err(unsupported(format!(
                        "more than {import_limit} chained imports exceed the pointer format's limit"
                    )));
                }
                let index =
                    u32::try_from(import_records.len()).map_err(|_| unsupported("chained-import count exceeds u32"))?;
                import_records.push(key);
                let record = ImportRecordId::new(index);
                entry.insert(record);
                record
            }
        };
        *bind_record = Some(record);
    }
    // --- chain the slots, one chain per page, and write them in ------------
    // Walk sorted non-overlapping segments and sorted fixups together, in one
    // linear pass that also catches fixups no segment covers.
    // `next` counts strides of 4 bytes in the plain 64-bit chains and 8 on
    // arm64e, where it is also a bit narrower to make room for the auth flag.
    // `pack` shifts it into place unmasked, so an overflow must fail here.
    let absolute = ABSOLUTE && (!arm64e || import_records.len() <= 0x10000);
    let pointer_format = match (arm64e, absolute) {
        (true, true) => 1u16, // DYLD_CHAINED_PTR_ARM64E
        (true, false) => DYLD_CHAINED_PTR_ARM64E_USERLAND,
        (false, true) => 2u16, // DYLD_CHAINED_PTR_64
        (false, false) => DYLD_CHAINED_PTR_64_OFFSET,
    };
    let stride = if arm64e { 8 } else { 4 };
    let next_limit = if arm64e { 0x7FF } else { 0xFFF };
    let mut seg_pages: Vec<Option<Vec<u16>>> = vec![None; segments.len()];
    let mut fixup_cursor = 0usize;
    for &segment_index in &segment_order {
        let seg = &segments[segment_index];
        if seg.size == 0 {
            continue;
        }
        if fixups.get(fixup_cursor).is_some_and(|fixup| fixup.offset < seg.offset) {
            return Err(invariant(format!(
                "chained fixup at {:#x} lies outside every segment span",
                fixups[fixup_cursor].offset
            )));
        }
        let seg_end = seg.offset + seg.size;
        let segment_start = fixup_cursor;
        while fixups.get(fixup_cursor).is_some_and(|fixup| fixup.offset < seg_end) {
            fixup_cursor += 1;
        }
        // One page_start entry per page through the last with a fixup, as
        // lld writes: the pages of a large zerofill tail need none, and
        // page_count is a u16.
        let n_pages = match fixup_cursor.checked_sub(1) {
            Some(last) if last >= segment_start => (fixups[last].offset - seg.offset) / page_size + 1,
            _ => 0,
        };
        let n_pages =
            usize::from(u16::try_from(n_pages).map_err(|_| {
                unsupported(format!("segment fixups span {n_pages} chained-fixup pages, exceeding u16"))
            })?);
        let mut starts = vec![DYLD_CHAINED_PTR_START_NONE; n_pages];
        let mut any = false;
        let mut i = segment_start;
        while i < fixup_cursor {
            let page = (fixups[i].offset - seg.offset) / page_size;
            // Sorted offsets need only an upper bound. Saturation also covers
            // a final page whose mathematical end is beyond u64::MAX.
            let page_last = (seg.offset + page * page_size).saturating_add(page_size - 1);
            let mut j = i;
            while j < fixup_cursor && fixups[j].offset <= page_last {
                j += 1;
            }
            let first = fixups[i].offset - seg.offset - page * page_size;
            let first = u16::try_from(first)
                .map_err(|_| unsupported(format!("chained-fixup page start {first:#x} exceeds the u16 field")))?;
            if first >= DYLD_CHAINED_PTR_START_MULTI {
                return Err(unsupported(format!(
                    "chained-fixup page start {first:#x} collides with dyld's reserved values"
                )));
            }
            let page_index = usize::from(
                u16::try_from(page).map_err(|_| unsupported(format!("chained-fixup page index {page} exceeds u16")))?,
            );
            starts[page_index] = first;
            any = true;
            for k in i..j {
                // `next` is the stride to the following fixup ON THIS PAGE; the
                // last one in a page terminates the chain with 0.
                let next = if k + 1 < j {
                    let delta = fixups[k + 1].offset - fixups[k].offset;
                    if delta == 0 || !delta.is_multiple_of(stride) {
                        return Err(invariant(format!(
                            "chained fixups at {:#x} and {:#x} are not separated by a nonzero \
                             {stride}-byte stride",
                            fixups[k].offset,
                            fixups[k + 1].offset,
                        )));
                    }
                    delta / stride
                } else {
                    0
                };
                if next > next_limit {
                    return Err(unsupported(format!(
                        "chained-fixup stride {next} exceeds the `next` field \
                         (page size {page_size:#x}, limit {next_limit:#x})"
                    )));
                }
                let f = &fixups[k];
                let prepared = match f.kind {
                    FixupKind::Rebase { target } => {
                        let target = if absolute && (!arm64e || f.auth.is_none()) {
                            (target & 0xff00_0000_0000_0000)
                                | (target & 0x00ff_ffff_ffff_ffff)
                                    .checked_add(image_base)
                                    .ok_or_else(|| unsupported("absolute chained rebase target overflows u64"))?
                        } else {
                            target
                        };
                        PreparedFixupKind::Rebase { target }
                    }
                    FixupKind::Bind { addend, .. } => {
                        let record =
                            bind_records[k].ok_or_else(|| invariant("missing prepared chained-import record"))?;
                        PreparedFixupKind::Bind {
                            record,
                            addend: if inline_bind_addend_fits(arm64e, f.auth, addend) { addend } else { 0 },
                        }
                    }
                };
                let v = if arm64e { pack_arm64e(prepared, f.auth, next)? } else { pack(prepared, next)? };
                // The slot's place in the file, which differs from its
                // runtime offset after a segment with zerofill sections.
                let at = (f.offset - seg.offset)
                    .checked_add(seg.file_offset)
                    .and_then(|at| usize::try_from(at).ok())
                    .ok_or_else(|| invariant(format!("fixup offset {:#x} does not fit usize", f.offset)))?;
                // A fixup site outside the image means the layout and the
                // relocation set disagree — refuse rather than panic.
                let Some(end) = at.checked_add(8).filter(|&end| end <= image.len()) else {
                    return Err(invariant(format!("fixup at {at:#x} lies outside the image")));
                };
                image[at..end].copy_from_slice(&v.to_le_bytes());
            }
            i = j;
        }
        seg_pages[segment_index] = any.then_some(starts);
    }
    if fixup_cursor != fixups.len() {
        return Err(invariant(format!(
            "{} of {} chained fixups lie outside every segment span and would never \
             be applied",
            fixups.len() - fixup_cursor,
            fixups.len()
        )));
    }

    // --- imports table and its strings -------------------------------------
    let symbol_bytes = imports.iter().try_fold(1usize, |size, imp| {
        size.checked_add(imp.name.len())
            .and_then(|size| size.checked_add(1))
            .ok_or_else(|| unsupported("chained-import symbol strings overflow usize"))
    })?;
    u32::try_from(symbol_bytes).map_err(|_| unsupported("chained-import symbol strings exceed 4 GiB"))?;
    let mut symbols = Vec::with_capacity(symbol_bytes);
    symbols.push(0); // index 0 is the empty string
    let mut name_offsets: Vec<u32> = Vec::with_capacity(imports.len());
    for imp in imports {
        let name_off =
            u32::try_from(symbols.len()).map_err(|_| unsupported("chained-import symbol strings exceed 4 GiB"))?;
        name_offsets.push(name_off);
        symbols.extend_from_slice(&imp.name);
        symbols.push(0);
    }
    let has_record_addends = import_records.iter().any(|&(_, addend)| addend != 0);
    let compact_fields_fit = import_records.iter().all(|&(original, addend)| {
        let original = original.index();
        let imp = &imports[original];
        (-15..=240).contains(&imp.lib_ordinal.raw())
            && name_offsets[original] <= 0x7f_ffff
            && i32::try_from(addend).is_ok()
    });
    let imports_format = if !compact_fields_fit {
        DYLD_CHAINED_IMPORT_ADDEND64
    } else if has_record_addends {
        DYLD_CHAINED_IMPORT_ADDEND
    } else {
        DYLD_CHAINED_IMPORT
    };

    let mut import_recs: Vec<u8> = Vec::new();
    for &(original, addend) in &import_records {
        let original = original.index();
        let imp = &imports[original];
        let name_off = name_offsets[original];
        match imports_format {
            DYLD_CHAINED_IMPORT | DYLD_CHAINED_IMPORT_ADDEND => {
                let ord = u32::from(ordinal8_bits(imp.lib_ordinal));
                let packed = ord | ((imp.weak as u32) << 8) | (name_off << 9);
                import_recs.extend_from_slice(&packed.to_le_bytes());
                if imports_format == DYLD_CHAINED_IMPORT_ADDEND {
                    let addend = i32::try_from(addend)
                        .map_err(|_| invariant(format!("chained import addend {addend} exceeds i32")))?;
                    import_recs.extend_from_slice(&addend.to_le_bytes());
                }
            }
            DYLD_CHAINED_IMPORT_ADDEND64 => {
                if !(-15..=65_520).contains(&imp.lib_ordinal.raw()) {
                    return Err(unsupported(format!(
                        "dylib ordinal {} does not fit a chained import",
                        imp.lib_ordinal.raw()
                    )));
                }
                let ord = u64::from(ordinal16_bits(imp.lib_ordinal));
                let packed = ord | ((imp.weak as u64) << 16) | ((name_off as u64) << 32);
                import_recs.extend_from_slice(&packed.to_le_bytes());
                import_recs.extend_from_slice(&addend.cast_unsigned().to_le_bytes());
            }
            _ => unreachable!(),
        }
    }

    // --- assemble ----------------------------------------------------------
    // `dyld_chained_starts_in_segment` begins with a u64 (`segment_offset`),
    // so both the starts blob and the seg-info table inside it are 8-byte
    // aligned. ld64 pads the 28-byte header to 32 and the seg_info_offset
    // table from 20 to 24 for a four-segment image; matching it is what makes
    // the offsets below land where dyld and `dyld_info` expect.
    const HEADER: usize = 28; // 7 x u32
    let starts_off = HEADER.next_multiple_of(8);
    let mut starts_blob: Vec<u8> = Vec::new();
    let segment_count =
        u32::try_from(segments.len()).map_err(|_| unsupported("chained-fixup segment count exceeds u32"))?;
    starts_blob.extend_from_slice(&segment_count.to_le_bytes());
    let seg_off_table = 4usize
        .checked_add(
            4usize
                .checked_mul(segments.len())
                .ok_or_else(|| unsupported("chained segment-offset table overflows usize"))?,
        )
        .and_then(|size| size.checked_add(7))
        .map(|size| size & !7)
        .ok_or_else(|| unsupported("chained segment-offset table overflows usize"))?;
    let mut seg_infos: Vec<u8> = Vec::new();
    let mut seg_offsets: Vec<u32> = Vec::new();
    for (si, pages) in seg_pages.iter().enumerate() {
        match pages {
            None => seg_offsets.push(0),
            Some(starts) => {
                let seg_offset = seg_off_table
                    .checked_add(seg_infos.len())
                    .ok_or_else(|| unsupported("chained segment-info offset overflows usize"))?;
                seg_offsets.push(
                    u32::try_from(seg_offset)
                        .map_err(|_| unsupported("chained segment-info offset exceeds the u32 field"))?,
                );
                let page_count =
                    u16::try_from(starts.len()).map_err(|_| unsupported("chained-fixup page count exceeds u16"))?;
                let size = 22usize
                    .checked_add(
                        2usize
                            .checked_mul(starts.len())
                            .ok_or_else(|| unsupported("chained segment-info size overflows usize"))?,
                    )
                    .ok_or_else(|| unsupported("chained segment-info size overflows usize"))?;
                let encoded_size =
                    u32::try_from(size).map_err(|_| unsupported("chained segment-info size exceeds u32"))?;
                seg_infos.extend_from_slice(&encoded_size.to_le_bytes());
                seg_infos.extend_from_slice(&encoded_page_size.to_le_bytes());
                seg_infos.extend_from_slice(&pointer_format.to_le_bytes());
                seg_infos.extend_from_slice(&segments[si].offset.to_le_bytes());
                seg_infos.extend_from_slice(&0u32.to_le_bytes()); // max_valid_pointer
                seg_infos.extend_from_slice(&page_count.to_le_bytes());
                for s in starts {
                    seg_infos.extend_from_slice(&s.to_le_bytes());
                }
            }
        }
    }
    for o in &seg_offsets {
        starts_blob.extend_from_slice(&o.to_le_bytes());
    }
    while starts_blob.len() < seg_off_table {
        starts_blob.push(0);
    }
    starts_blob.extend_from_slice(&seg_infos);
    while !starts_blob.len().is_multiple_of(8) {
        starts_blob.push(0);
    }

    let imports_off = starts_off
        .checked_add(starts_blob.len())
        .ok_or_else(|| unsupported("chained imports offset overflows usize"))?;
    let symbols_off = imports_off
        .checked_add(import_recs.len())
        .ok_or_else(|| unsupported("chained symbols offset overflows usize"))?;
    let encoded_starts_off = u32::try_from(starts_off).map_err(|_| unsupported("chained starts offset exceeds u32"))?;
    let encoded_imports_off =
        u32::try_from(imports_off).map_err(|_| unsupported("chained imports offset exceeds u32"))?;
    let encoded_symbols_off =
        u32::try_from(symbols_off).map_err(|_| unsupported("chained symbols offset exceeds u32"))?;
    let import_count =
        u32::try_from(import_records.len()).map_err(|_| unsupported("chained import count exceeds u32"))?;

    let capacity = symbols_off
        .checked_add(symbols.len())
        .and_then(|size| size.checked_add(8))
        .ok_or_else(|| unsupported("chained-fixup blob size overflows usize"))?;
    let mut out = Vec::with_capacity(capacity);
    out.extend_from_slice(&0u32.to_le_bytes()); // fixups_version
    out.extend_from_slice(&encoded_starts_off.to_le_bytes());
    out.extend_from_slice(&encoded_imports_off.to_le_bytes());
    out.extend_from_slice(&encoded_symbols_off.to_le_bytes());
    out.extend_from_slice(&import_count.to_le_bytes());
    out.extend_from_slice(&imports_format.to_le_bytes());
    out.extend_from_slice(&0u32.to_le_bytes()); // symbols_format: uncompressed
    while out.len() < starts_off {
        out.push(0);
    }
    out.extend_from_slice(&starts_blob);
    out.extend_from_slice(&import_recs);
    out.extend_from_slice(&symbols);
    while out.len() % 8 != 0 {
        out.push(0);
    }
    Ok(out)
}
