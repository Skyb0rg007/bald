//! Build the `__TEXT,__unwind_info` section from resolved compact-unwind
//! entries. This is the format `libunwind` reads to unwind arm64 frames
//! (backtraces and C++ exception propagation).
//!
//! We emit "regular" second-level pages (full `(functionOffset, encoding)`
//! pairs) — simpler than the compressed form and equally valid. Personalities
//! and LSDAs are carried through so exception frames resolve their handlers.

use bald_macho::*;

/// One resolved compact-unwind record, addresses image-relative.
pub struct UnwindEntry {
    /// Function start, as an offset from the image base.
    pub func_off: u32,
    /// The arch encoding, already carrying the personality index and HAS_LSDA
    /// bit where applicable.
    pub encoding: u32,
    /// LSDA address (image-relative) if this frame has one.
    pub lsda_off: Option<u32>,
}

/// Max regular-page entries: a page is 4 KiB; header 8 + 8 bytes/entry.
pub const PAGE_ENTRIES: usize = (0x1000 - 8) / 8;

/// Byte size of the `__unwind_info` section for the given counts. Must match
/// what `encode` produces so the section can be sized before layout.
pub fn section_size(entry_count: usize, lsda_count: usize, pers_count: usize) -> usize {
    if entry_count == 0 {
        return 0;
    }
    let n_pages = entry_count.div_ceil(PAGE_ENTRIES);
    28                       // header
        + pers_count * 4     // personalities
        + (n_pages + 1) * 12 // top-level index + sentinel
        + lsda_count * 8     // LSDA index array
        + n_pages * 8        // regular page headers
        + entry_count * 8 // regular page entries
}

/// Encode the `__unwind_info` section. `entries` must be sorted by `func_off`.
/// `personalities` are image-relative offsets of the personality pointers
/// (GOT slots); the encodings reference them by 1-based index.
/// `end_off` is the image offset just past the last function (index sentinel).
pub fn encode(entries: &[UnwindEntry], personalities: &[u32], end_off: u32) -> Vec<u8> {
    // Chunk entries into second-level pages.
    let pages: Vec<&[UnwindEntry]> = entries.chunks(PAGE_ENTRIES).collect();
    let n_pages = pages.len();

    // LSDA index array: one (funcOff, lsdaOff) per entry that has an LSDA.
    let lsda_entries: Vec<(u32, u32)> = entries
        .iter()
        .filter_map(|e| e.lsda_off.map(|l| (e.func_off, l)))
        .collect();

    // Layout offsets within the section.
    let header_size = 4 * 7;
    let common_off = header_size;
    let common_count = 0usize; // regular pages need no common encodings
    let pers_off = common_off + common_count * 4;
    let index_off = pers_off + personalities.len() * 4;
    let index_count = n_pages + 1; // + sentinel
    let lsda_index_off = index_off + index_count * 12;
    let pages_off = lsda_index_off + lsda_entries.len() * 8;

    let mut out = Vec::new();
    let w32 = |out: &mut Vec<u8>, v: u32| out.extend_from_slice(&v.to_le_bytes());

    // Header.
    w32(&mut out, 1); // version
    w32(&mut out, common_off as u32);
    w32(&mut out, common_count as u32);
    w32(&mut out, pers_off as u32);
    w32(&mut out, personalities.len() as u32);
    w32(&mut out, index_off as u32);
    w32(&mut out, index_count as u32);

    // Personalities.
    for &p in personalities {
        w32(&mut out, p);
    }

    // Top-level index: one entry per page + a sentinel. Each page's LSDA slice
    // is contiguous because entries are function-ordered.
    let mut lsda_cursor = 0usize;
    let mut page_cursor = pages_off;
    for page in &pages {
        let first_func = page[0].func_off;
        let lsda_here = lsda_index_off + lsda_cursor * 8;
        w32(&mut out, first_func);
        w32(&mut out, page_cursor as u32);
        w32(&mut out, lsda_here as u32);
        lsda_cursor += page.iter().filter(|e| e.lsda_off.is_some()).count();
        page_cursor += 8 + page.len() * 8; // regular page header + entries
    }
    // Sentinel: past-the-end function offset, no page, end of LSDA array.
    w32(&mut out, end_off);
    w32(&mut out, 0);
    w32(&mut out, (lsda_index_off + lsda_entries.len() * 8) as u32);

    // LSDA index array.
    for (func, lsda) in &lsda_entries {
        w32(&mut out, *func);
        w32(&mut out, *lsda);
    }

    // Regular second-level pages.
    for page in &pages {
        w32(&mut out, UNWIND_SECOND_LEVEL_REGULAR);
        // entryPageOffset (u16) + entryCount (u16).
        out.extend_from_slice(&8u16.to_le_bytes());
        out.extend_from_slice(&(page.len() as u16).to_le_bytes());
        for e in page.iter() {
            w32(&mut out, e.func_off);
            w32(&mut out, e.encoding);
        }
    }

    out
}
