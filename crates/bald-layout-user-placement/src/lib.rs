//! Placement the command line asks for on top of the ordinary layout:
//! `--section-order` (see [`order`]), the `-z separate-*` padding between
//! LOAD segments, `-Trodata-segment` and `-Tldata-segment`, and
//! `--physical-image-base`.

pub mod empty_data;
pub mod order;

use bald_address_domains::Lma;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{PF_R, PF_W, PF_X, SHF_ALLOC};
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;

/// Under `-Tldata-segment`, the x86-64 large-model data leaves the ordinary
/// segments for a pair of its own after everything else, the way GNU ld's
/// default script puts it at `SEGMENT_START("ldata-segment", .)`: first
/// `.lrodata`, then `.ldata`. `.lbss` stays behind `.bss`, as it does there.
/// A built-in layout whose `.text` has a start address (`-Ttext`) also puts
/// `.lrodata` there, after the moved text: GNU ld does so in any case, and
/// LLD lays it out after a moved `.text` as well, while the run ahead of the
/// text would leave it at the default image base.
pub fn large_data_rank(control: &LayoutControl, name: &[u8], text_start: bool) -> Option<u32> {
    match name {
        b".lrodata" if text_start || control.ldata_segment.is_some() => Some(45),
        b".ldata" if control.ldata_segment.is_some() || text_start && !control.ld_lld => Some(46),
        _ => None,
    }
}

/// The addresses `-Trodata-segment` and `-Tldata-segment` give LOAD
/// segments, as (segment index, address, option).
pub fn segment_addresses(
    control: &LayoutControl,
    segments: &[Segment],
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    page: u64,
    separate: bool,
) -> Vec<(usize, u64, &'static str)> {
    let mut placed = Vec::new();
    if control.rodata_segment.is_none() && control.ldata_segment.is_none() {
        return placed;
    }
    let large = |seg: &Segment| large_data_rank(control, &outsecs[order[seg.first].index()].name, false).is_some();
    if let Some(addr) = control.ldata_segment
        && let Some(i) = segments.iter().position(&large)
    {
        placed.push((i, addr, "-Tldata-segment"));
    }
    // The read-only data segment is the first one after the text that is
    // neither writable nor executable. With no such segment, the script
    // cursor still moves: the following writable segment starts there.
    if let Some(addr) = control.rodata_segment
        && (control.ld_lld || separate)
    {
        let text_end = segments.iter().position(|seg| seg.flags & PF_X != 0).map_or(0, |i| i + 1);
        if let Some((i, addr)) = segments[text_end..]
            .iter()
            .position(|seg| seg.flags == PF_R && seg.first <= seg.last && !large(seg))
            .map(|i| (i, addr))
            .or_else(|| {
                segments[text_end..]
                    .iter()
                    .position(|seg| seg.flags & PF_W != 0 && !large(seg))
                    .map(|i| (i, align_up(addr, page) + (addr & (page - 1))))
            })
        {
            placed.push((text_end + i, addr, "-Trodata-segment"));
        }
    }
    placed
}

/// Whether `-z separate-*` puts a page boundary between segments with these
/// permissions.
fn pads_between(separate: SeparateCode, prev_flags: u32, flags: u32) -> bool {
    match separate {
        SeparateCode::Loadable => true,
        SeparateCode::Code => prev_flags & PF_X != flags & PF_X,
        SeparateCode::Off => false,
    }
}

/// Where the next LOAD segment starts in memory and in the file, given where
/// the previous one ended, under `-z separate-*`.
pub fn next_segment_start(
    separate: SeparateCode,
    prev_flags: u32,
    flags: u32,
    vaddr: u64,
    off: u64,
    page: u64,
) -> Option<(u64, u64)> {
    if pads_between(separate, prev_flags, flags) {
        return Some((
            bald_arithmetic::checked_align_up_pow2(vaddr, page)?,
            bald_arithmetic::checked_align_up_pow2(off, page)?,
        ));
    }
    // The file page is shared: both segments map it. In memory the next one
    // moves up a page, keeping its offset within the page, so the two never
    // share a virtual page and each keeps its own protection.
    let vaddr = if !vaddr.is_multiple_of(page) { vaddr.checked_add(page)? } else { vaddr };
    Some((vaddr, off.checked_add(vaddr.wrapping_sub(off) & (page - 1))?))
}

/// The smallest file offset at or after `off` that is congruent to `vaddr`
/// modulo the page size, as a LOAD segment requires.
pub(crate) fn align_with_skew(off: u64, page: u64, vaddr: u64) -> u64 {
    off + (vaddr.wrapping_sub(off) & (page - 1))
}

/// `--physical-image-base`: give the LOAD segments physical addresses from
/// ADDR on, the way Mold does for firmware that is flashed at one address
/// and runs at another. A segment keeps p_paddr == p_vaddr, so it can run in
/// place, as long as every one before it did and it lies within two pages of
/// where the packed run has got to; after that the rest are packed.
pub fn apply_physical_image_base(base: u64, page: u64, segments: &mut [Segment], outsecs: &mut [OutputSection]) {
    let mut addr = base;
    let mut in_sync = false;
    for (i, seg) in segments.iter_mut().enumerate() {
        if i == 0 {
            in_sync = seg.vaddr == addr;
            seg.paddr = addr;
            addr += seg.memsz;
        } else if in_sync && addr <= seg.vaddr && seg.vaddr < addr + page * 2 {
            seg.paddr = seg.vaddr;
            addr = seg.vaddr + seg.memsz;
        } else {
            in_sync = false;
            seg.paddr = addr;
            addr += seg.memsz;
        }
    }
    // A section's load address is where its segment's image puts it.
    for section in outsecs.iter_mut().filter(|s| s.flags & SHF_ALLOC != 0) {
        if let Some(seg) =
            segments.iter().find(|seg| seg.vaddr <= section.addr && section.addr < seg.vaddr + seg.memsz.max(1))
        {
            section.lma = Lma::new(seg.paddr + (section.addr - seg.vaddr));
        }
    }
}

/// Layout the link already has that these options cannot be combined with,
/// refused by name rather than half-applied.
pub fn validate(control: &LayoutControl, script: bool, section_start: bool, one_segment: bool) -> anyhow::Result<()> {
    let refuse = |what: &str| Err(bald_error::unsupported(what.to_string()));
    let ordered = !control.section_order.is_empty();
    if script && (ordered || control.physical_image_base.is_some()) {
        return refuse(
            "--section-order and --physical-image-base lay out the image themselves, \
             and so does a SECTIONS command (its AT() sets load addresses)",
        );
    }
    if ordered && section_start {
        return refuse("--section-start may not be used with --section-order");
    }
    if ordered && one_segment {
        return refuse("--section-order cannot be combined with -N/-n: it builds its own segments");
    }
    // They move segments of the built-in layout, which an order replaces. A
    // script reads them through `SEGMENT_START("rodata-segment", ...)` and
    // `SEGMENT_START("ldata-segment", ...)`, as GNU ld's do.
    if ordered && (control.rodata_segment.is_some() || control.ldata_segment.is_some()) {
        return refuse(
            "-Trodata-segment and -Tldata-segment place segments of the built-in layout, \
             which --section-order replaces",
        );
    }
    Ok(())
}

/// Shared LOAD pages must preserve both their file mapping and every
/// permission the earlier payload needs. Later mappings may add permissions.
pub fn check_pages(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    segments: &[Segment],
    page: u64,
    lld: bool,
) -> anyhow::Result<()> {
    // LLD allows explicitly placed payload to overlay mapped ELF headers.
    // Exclude only the header-only mapping: it must not hide a conflicting
    // pair of payload LOADs when its own end extends beyond the first one.
    let mut loads: Vec<&Segment> =
        segments.iter().filter(|seg| seg.memsz > 0 && !(lld && seg.first > seg.last && seg.offset == 0)).collect();
    loads.sort_unstable_by_key(|seg| seg.vaddr);
    let Some((&first, rest)) = loads.split_first() else {
        return Ok(());
    };
    let mut low = first;
    for &high in rest {
        let low_end = align_up(low.vaddr.saturating_add(low.memsz), page);
        if high.vaddr & !(page - 1) < low_end
            && (low.flags & !high.flags != 0 && low.first <= low.last && high.first <= high.last
                || low.offset.wrapping_sub(low.vaddr) != high.offset.wrapping_sub(high.vaddr))
        {
            let name = |seg: &Segment| {
                if seg.first > seg.last {
                    return "ELF headers".to_owned();
                }
                String::from_utf8_lossy(&outsecs[order[seg.first].index()].name).into_owned()
            };
            return Err(bald_error::invalid_invocation(format!(
                "the LOAD segment of {} [{:#x}, {:#x}) and the one of {} [{:#x}, {:#x}) share \
                 a {page:#x}-byte page, which one would map over the other; place them \
                 (-T, --section-start) at least a page apart",
                name(low),
                low.vaddr,
                low.vaddr + low.memsz,
                name(high),
                high.vaddr,
                high.vaddr + high.memsz,
            )));
        }
        if high.vaddr.saturating_add(high.memsz) > low.vaddr.saturating_add(low.memsz) {
            low = high;
        }
    }
    Ok(())
}

pub fn shared_page_offset(segments: &[Segment], visited: &[usize], addr: u64, page: u64) -> Option<u64> {
    visited.iter().rev().find_map(|&index| {
        let segment = &segments[index];
        if addr < segment.vaddr || addr & !(page - 1) >= align_up(segment.vaddr.saturating_add(segment.memsz), page) {
            return None;
        }
        let offset = segment.offset.checked_add(addr - segment.vaddr)?;
        (offset >= segment.offset.checked_add(segment.filesz)?).then_some(offset)
    })
}
/// The `--section-start` segments GNU maps the ELF headers below, visited
/// first: those below the image base, and, when the first segment is placed
/// (`-Ttext`) above the lowest of them, that lowest one, the image's lowest.
pub fn low_segments(placed: &[Option<u64>], detached: &[bool], base: u64, lld: bool) -> Vec<bool> {
    let lowest = (0..placed.len()).filter(|&i| detached[i]).filter_map(|i| placed[i]).min();
    let below_first = |at: u64| !lld && placed.first().copied().flatten().is_some_and(|first| at < first);
    let low = |at: u64| at < base || below_first(at) && Some(at) == lowest;
    (0..placed.len()).map(|i| detached[i] && placed[i].is_some_and(low)).collect()
}
pub fn named_low_segment(placed: &[Option<u64>], detached: &[bool], base: u64) -> Option<(u64, usize)> {
    (1..placed.len())
        .filter(|&i| !detached[i])
        .filter_map(|i| Some((placed[i]?, i)))
        .filter(|&(addr, _)| addr < base)
        .min()
        .filter(|&(addr, _)| placed[0].is_none_or(|first| first > addr))
}
pub fn lower(
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    segments: &mut [Segment],
    delta: u64,
    relro_start: &mut Option<u64>,
    relro_end: &mut u64,
) {
    for seg in segments {
        seg.vaddr -= delta;
        seg.paddr -= delta;
        for &sec in &order[seg.first..=seg.last] {
            let section = &mut outsecs[sec];
            section.addr -= delta;
            section.lma -= delta;
        }
    }
    if let Some(start) = relro_start {
        *start -= delta;
        *relro_end -= delta;
    }
}

/// A GNU -Ttext at the image base places an earlier metadata prefix after
/// the code, within its LOAD, while retaining the prefix's default VMA.
pub fn embedded_text(
    sections: &[OutputSection],
    order: &[OutputSectionId],
    segments: &[Segment],
    starts: &[(String, u64)],
    base: u64,
) -> bool {
    starts.iter().any(|(name, address)| name == ".text" && *address == base)
        && segments.first().is_some_and(|segment| {
            segment.first < segment.last
                && sections[order[segment.first]].name.as_ref() != b".text"
                && order[segment.first..=segment.last].iter().any(|id| sections[*id].name.as_ref() == b".text")
        })
}
pub fn place_embedded_text(
    text: &OutputSection,
    address: u64,
    prefix: u64,
    (segment_address, segment_offset): (u64, u64),
    vaddr: &mut u64,
    offset: &mut u64,
) -> anyhow::Result<()> {
    if address.checked_add(text.size).is_none_or(|end| end > prefix) {
        anyhow::bail!("section .text overlaps the metadata preceding it");
    }
    *vaddr = address;
    *offset = segment_offset + address - segment_address;
    Ok(())
}

/// Prefix code and metadata retain their VMAs when -Ttext rewinds within
/// their page. They must share the text's mapping instead of overlaying it.
pub fn coalesce_text_prefix(
    segments: &mut Vec<Segment>,
    sections: &[OutputSection],
    order: &[OutputSectionId],
    starts: &[(String, u64)],
) -> bool {
    if segments.is_empty()
        || segments.iter().any(|segment| {
            segment.flags & PF_W != 0
                || order[segment.first..=segment.last]
                    .iter()
                    .any(|id| starts.iter().any(|(name, _)| name.as_bytes() == sections[*id].name.as_ref()))
        })
    {
        return false;
    }
    let last = segments.last().unwrap().last;
    let flags = segments.iter().fold(0, |flags, segment| flags | segment.flags);
    segments[0].last = last;
    segments[0].flags = flags;
    segments.truncate(1);
    true
}
