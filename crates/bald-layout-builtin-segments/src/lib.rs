//! The built-in layout's address assignment: each load segment's sections
//! placed in order, page-separated as the segment flags ask, with the
//! RELRO run and `--section-start`/`-T` placements.

use anyhow::Result;
use bald_args_elf::Magic;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf::{PF_W, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_user_placement as user_placement;

/// Whether an output section belongs to the RELRO run. Under `-z now` the
/// PLT's slots do: `.got.plt`, or ppc64's data `.plt` (not SPARC's code).
pub fn is_relro(name: &[u8], flags: u64, now: bool) -> bool {
    matches!(
        name,
        b".preinit_array"
            | b".init_array"
            | b".fini_array"
            | b".dynamic"
            | b".got"
            | b".toc"
            | b".got2"
            | b".data.rel.ro"
    ) || (now
        && (name == b".got.plt"
            || (name == b".plt" && flags & (SHF_WRITE | SHF_EXECINSTR) == SHF_WRITE)))
}

pub struct BuiltinLayout<'a, 'opts> {
    pub outsecs: &'a mut [OutputSection],
    pub order: &'a [OutputSectionId],
    pub segments: &'a mut [Segment],
    pub section_start: &'opts [(String, u64)],
    pub control: &'opts LayoutControl,
    pub magic: Magic,
    pub now: bool,
    pub base: u64,
    pub page: u64,
    pub relro_enabled: bool,
    /// No headers lead the first segment (a raw image).
    pub headerless: bool,
    /// The padding between segments (`-z separate-*`).
    pub separate: SeparateCode,
    /// GNU ld's RELRO placement for a raw image: the data segment starts on
    /// a page, moved up so its RELRO sections end on one.
    pub ld_relro: bool,
    pub vaddr: &'a mut u64,
    pub off: &'a mut u64,
    pub relro_start: &'a mut Option<u64>,
    pub relro_end: &'a mut u64,
}

pub fn layout(inputs: BuiltinLayout<'_, '_>) -> Result<()> {
    let BuiltinLayout {
        outsecs,
        order,
        segments,
        section_start,
        control,
        magic,
        now,
        base,
        page,
        relro_enabled,
        headerless,
        separate,
        ld_relro,
        vaddr,
        off,
        relro_start,
        relro_end,
    } = inputs;
    let requested = user_placement::segment_addresses(control, segments, outsecs, order);
    let mut prev_flags = 0;
    let mut data_placed = false;
    for (seg_idx, seg) in segments.iter_mut().enumerate() {
        let before = *vaddr;
        if seg_idx > 0 {
            (*vaddr, *off) = user_placement::next_segment_start(
                separate, prev_flags, seg.flags, *vaddr, *off, page,
            );
        }
        prev_flags = seg.flags;
        if ld_relro && seg.flags & PF_W != 0 && !data_placed {
            data_placed = true;
            *vaddr = relro_base(
                outsecs,
                &order[seg.first..=seg.last],
                align_up(before, page),
                page,
                now,
            );
            *off += vaddr.wrapping_sub(*off) & (page - 1);
        }
        let first_name = &outsecs[order[seg.first].index()].name;
        let placed_addr = section_start
            .iter()
            .find_map(|(name, addr)| {
                (name.as_bytes() == first_name.as_ref()).then_some((*addr, "--section-start"))
            })
            .or_else(|| {
                let &(_, addr, option) = requested.iter().find(|(i, _, _)| *i == seg_idx)?;
                Some((addr, option))
            });
        // An address below the layout so far restarts it there, as GNU ld
        // does for `-Ttext=0x7c00`: what follows is laid out after it, and
        // an actual overlap is the section-address check's to report.
        if let Some((addr, _)) = placed_addr {
            *off = align_up(*off, page) + (addr & (page - 1));
            *vaddr = addr;
        }
        let placed_addr = placed_addr.map(|(addr, _)| addr);
        let leads_headers = seg_idx == 0 && placed_addr.is_none() && !headerless;
        // A section aligned beyond the page (`_Alignas(1 << 20)`) keeps that
        // alignment at run time only if p_align says so, and the loader then
        // wants the offset congruent to the address modulo it, as lld lays
        // it out. -N/-n images promise no alignment at all.
        let widest = order[seg.first..=seg.last]
            .iter()
            .map(|section| outsecs[section.index()].align)
            .max()
            .unwrap_or(1);
        if magic == Magic::Normal && widest > page && !leads_headers {
            *off += vaddr.wrapping_sub(*off) & (widest - 1);
        }
        let (seg_vaddr, seg_off) = if leads_headers {
            (base, 0)
        } else {
            (*vaddr, *off)
        };
        seg.vaddr = seg_vaddr;
        seg.paddr = seg_vaddr;
        seg.offset = seg_off;
        seg.align = if magic == Magic::Normal
            && widest > page
            && seg_vaddr.wrapping_sub(seg_off) & (widest - 1) == 0
        {
            widest
        } else {
            0
        };
        let mut prev_relro = false;
        let mut wrote_writable = false;
        for &sec in &order[seg.first..=seg.last] {
            let section = &mut outsecs[sec.index()];
            if magic == Magic::NMagic && !wrote_writable && section.flags & SHF_WRITE != 0 {
                wrote_writable = true;
                let aligned = align_up(*vaddr, page);
                *off += aligned - *vaddr;
                *vaddr = aligned;
            }
            // A read-only section (`-z rodynamic`'s `.dynamic`) is protected
            // already and does not belong in the RELRO run.
            let this_relro = relro_enabled
                && section.flags & SHF_WRITE != 0
                && is_relro(&section.name, section.flags, now);
            if prev_relro && !this_relro {
                let aligned = align_up(*vaddr, page);
                *off += aligned - *vaddr;
                *vaddr = aligned;
                *relro_end = *vaddr;
            }
            prev_relro = this_relro;
            if section.flags & SHF_TLS != 0 && section.is_nobits() {
                section.addr = align_up(*vaddr, section.align);
                section.lma = section.addr;
                section.offset = *off;
                continue;
            }
            let pad = align_up(*vaddr, section.align) - *vaddr;
            *vaddr += pad;
            section.addr = *vaddr;
            section.lma = *vaddr;
            if section.is_nobits() {
                section.offset = *off;
            } else {
                *off += pad;
                section.offset = *off;
                *off += section.size;
            }
            *vaddr += section.size;
            if this_relro {
                relro_start.get_or_insert(section.addr);
                *relro_end = *vaddr;
            }
        }
        seg.filesz = *off - seg_off;
        seg.memsz = *vaddr - seg_vaddr;
    }
    Ok(())
}

/// The sections GNU ld's default script puts between `DATA_SEGMENT_ALIGN`
/// and `DATA_SEGMENT_RELRO_END`.
pub fn is_ld_relro(name: &[u8], flags: u64, now: bool) -> bool {
    is_relro(name, flags, now)
        || matches!(name, b".tdata" | b".tbss" | b".ctors" | b".dtors" | b".jcr")
}

/// Where GNU ld starts a data segment under RELRO
/// (`lang_size_relro_segment_1`): from the page `base`, moved up so the
/// RELRO sections leading `sections` end on a page boundary.
fn relro_base(
    outsecs: &[OutputSection],
    sections: &[OutputSectionId],
    base: u64,
    page: u64,
    now: bool,
) -> u64 {
    let relro: Vec<&OutputSection> = sections
        .iter()
        .map(|section| &outsecs[section.index()])
        .take_while(|section| is_ld_relro(&section.name, section.flags, now))
        .collect();
    // A `.tbss` takes no address space in the segment.
    let size = |section: &OutputSection| {
        if section.flags & SHF_TLS != 0 && section.is_nobits() {
            0
        } else {
            section.size
        }
    };
    let end = relro.iter().fold(base, |end, section| {
        align_up(end, section.align.max(1)) + size(section)
    });
    if end == base {
        return base;
    }
    relro
        .iter()
        .rev()
        .fold(align_up(end, page), |desired, section| {
            (desired - size(section)) & !(section.align.max(1) - 1)
        })
}
