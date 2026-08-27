//! Build the `__TEXT,__unwind_info` section from resolved compact-unwind
//! entries. This is the format `libunwind` reads to unwind arm64 frames
//! (backtraces and C++ exception propagation).
//!
//! We emit "regular" second-level pages (full `(functionOffset, encoding)`
//! pairs) — simpler than the compressed form and equally valid. Personalities
//! and LSDAs are carried through so exception frames resolve their handlers.

use bald_macho::UNWIND_SECOND_LEVEL_REGULAR;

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

/// Offset of each function's FDE within `__eh_frame`, keyed by function
/// address, as `(function address, FDE offset)` pairs.
///
/// A compact-unwind entry in DWARF mode (`*_MODE_DWARF`) carries the offset of
/// the function's FDE in the low 24 bits of its encoding, and the compiler
/// leaves that field zero — it cannot know where the FDEs will land. The
/// linker has to fill it in. Rust builds depend on this heavily: 916 of the
/// 1247 compact-unwind entries in libstd are DWARF mode, so leaving the field
/// at zero points every one of them at the start of the section (a CIE) and
/// the unwinder fails before it can look for a handler.
///
/// `eh` is the relocated section content and `eh_addr` its virtual address.
/// Malformed input is skipped rather than reported: this augments unwind data
/// that is already optional, so a section we cannot parse should cost missing
/// entries, not the link.
pub fn fde_offsets(eh: &[u8], eh_addr: u64) -> Vec<(u64, u32)> {
    // FDE pointer encoding per CIE, by the CIE's offset in the section.
    let mut cie_enc: Vec<(usize, u8)> = Vec::new();
    let mut out: Vec<(u64, u32)> = Vec::new();
    let mut p = 0usize;
    while p + 8 <= eh.len() {
        let len = u32::from_le_bytes(eh[p..p + 4].try_into().unwrap()) as usize;
        // Each input __eh_frame section may carry its own zero terminator,
        // and the output concatenates several such sections (plus alignment
        // padding). A zero therefore ends one contribution, not the synthetic
        // output section. Advance one word and look for the next CIE. Stopping
        // at the first terminator made every later object's FDE unfindable.
        if len == 0 {
            p += 4;
            continue;
        }
        // 64-bit DWARF lengths do not occur in Mach-O unwind sections.
        if len == 0xffff_ffff {
            break;
        }
        let next = p + 4 + len;
        if next > eh.len() {
            break;
        }
        let id = u32::from_le_bytes(eh[p + 4..p + 8].try_into().unwrap());
        if id == 0 {
            if let Some(enc) = parse_cie_fde_encoding(&eh[p + 8..next]) {
                cie_enc.push((p, enc));
            }
        } else {
            // The CIE pointer is the distance back from this field.
            let cie_at = (p + 4).checked_sub(id as usize);
            if let Some(cie_at) = cie_at
                && let Some(&(_, enc)) = cie_enc.iter().find(|&&(o, _)| o == cie_at)
            {
                let at = p + 8;
                if let Some(func) = read_encoded(eh, at, enc, eh_addr) {
                    out.push((func, p as u32));
                }
            }
        }
        p = next;
    }
    out
}

/// The `R` augmentation byte of a CIE: how its FDEs encode `pc_begin`.
/// `body` starts at the version byte. Returns None unless the CIE has a `z`
/// augmentation, which is the only form that describes its own encodings.
fn parse_cie_fde_encoding(body: &[u8]) -> Option<u8> {
    let mut i = 0usize;
    let version = *body.first()?;
    i += 1;
    let aug_start = i;
    while *body.get(i)? != 0 {
        i += 1;
    }
    let aug = &body[aug_start..i];
    i += 1;
    if !aug.starts_with(b"z") {
        return None;
    }
    uleb(body, &mut i)?; // code alignment factor
    sleb(body, &mut i)?; // data alignment factor
    if version == 1 {
        i += 1; // return address register, one byte in version 1
    } else {
        uleb(body, &mut i)?;
    }
    let aug_len = uleb(body, &mut i)? as usize;
    let aug_end = i.checked_add(aug_len)?;
    for c in &aug[1..] {
        match c {
            b'L' => i += 1,                      // LSDA encoding
            b'R' => return body.get(i).copied(), // FDE pointer encoding
            b'P' => {
                let enc = *body.get(i)?;
                i += 1;
                i += encoded_size(enc)?;
            }
            b'S' | b'B' | b'G' => {}
            _ => return None,
        }
        if i > aug_end {
            return None;
        }
    }
    None
}

/// Size in bytes of a DWARF pointer with this encoding, for fixed-width forms.
fn encoded_size(enc: u8) -> Option<usize> {
    match enc & 0x0f {
        0x00 | 0x04 | 0x0c => Some(8), // absptr, udata8, sdata8
        0x02 | 0x0a => Some(2),        // udata2, sdata2
        0x03 | 0x0b => Some(4),        // udata4, sdata4
        _ => None,                     // LEB forms do not appear here
    }
}

/// Read a DWARF-encoded pointer at `at`, applying pc-relative adjustment.
fn read_encoded(d: &[u8], at: usize, enc: u8, sec_addr: u64) -> Option<u64> {
    let raw: i64 = match enc & 0x0f {
        0x00 | 0x04 => i64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?),
        0x0c => i64::from_le_bytes(d.get(at..at + 8)?.try_into().ok()?),
        0x03 => u32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as i64,
        0x0b => i32::from_le_bytes(d.get(at..at + 4)?.try_into().ok()?) as i64,
        0x02 => u16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?) as i64,
        0x0a => i16::from_le_bytes(d.get(at..at + 2)?.try_into().ok()?) as i64,
        _ => return None,
    };
    match enc & 0x70 {
        0x00 => Some(raw as u64), // absolute
        0x10 => Some((sec_addr.wrapping_add(at as u64)).wrapping_add(raw as u64)), // pcrel
        _ => None,
    }
}

fn uleb(d: &[u8], i: &mut usize) -> Option<u64> {
    let (mut v, mut shift) = (0u64, 0u32);
    loop {
        let b = *d.get(*i)?;
        *i += 1;
        v |= ((b & 0x7f) as u64) << shift;
        if b & 0x80 == 0 {
            return Some(v);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

fn sleb(d: &[u8], i: &mut usize) -> Option<i64> {
    let (mut v, mut shift) = (0i64, 0u32);
    loop {
        let b = *d.get(*i)?;
        *i += 1;
        v |= ((b & 0x7f) as i64) << shift;
        shift += 7;
        if b & 0x80 == 0 {
            if shift < 64 && b & 0x40 != 0 {
                v |= -1i64 << shift;
            }
            return Some(v);
        }
        if shift > 63 {
            return None;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn append_cie_and_fde(out: &mut Vec<u8>, section_addr: u64, function: u64) -> u32 {
        let cie_at = out.len();
        // CIE: version 1, zR augmentation, pc_begin encoded as pcrel+sdata4.
        let cie_body = [1, b'z', b'R', 0, 1, 0x78, 30, 1, 0x1b, 0, 0, 0];
        out.extend_from_slice(&(4u32 + cie_body.len() as u32).to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&cie_body);

        let fde_at = out.len();
        out.extend_from_slice(&12u32.to_le_bytes());
        out.extend_from_slice(&((fde_at + 4 - cie_at) as u32).to_le_bytes());
        let field_addr = section_addr + fde_at as u64 + 8;
        out.extend_from_slice(&((function as i64 - field_addr as i64) as i32).to_le_bytes());
        out.extend_from_slice(&4u32.to_le_bytes());
        fde_at as u32
    }

    #[test]
    fn fde_scan_continues_after_input_terminators_and_padding() {
        let section_addr = 0x1_0000_0000;
        let mut eh = Vec::new();
        let first = append_cie_and_fde(&mut eh, section_addr, section_addr + 0x1000);
        // One input section's terminator followed by alignment padding.
        eh.extend_from_slice(&[0; 12]);
        let second = append_cie_and_fde(&mut eh, section_addr, section_addr + 0x2000);
        eh.extend_from_slice(&0u32.to_le_bytes());

        assert_eq!(
            fde_offsets(&eh, section_addr),
            vec![
                (section_addr + 0x1000, first),
                (section_addr + 0x2000, second)
            ]
        );
    }
}
