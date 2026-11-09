use anyhow::Result;
use bald_args_elf::Magic;
use bald_arithmetic::{align_up_pow2 as align_up, checked_align_up_pow2 as checked_align_up};
use bald_elf_types::{Arch, PF_R, PF_W, PF_X, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_insert_contract::{DATA_ORDER, DATA_START_ORDER, GOT_ORDER, default_order, inserted_position};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_user_placement as user_placement;
/// GNU's empty default descriptions pass an explicit start to the next
/// nonempty statement. Output symbols still use the logical script cursor.
#[cold]
pub fn empty_starts(
    starts: &[(String, u64)],
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
) -> Vec<(usize, u64)> {
    empty_starts_with_cursor(starts, outsecs, order, None)
}
#[cold]
pub fn empty_starts_with_cursor(
    starts: &[(String, u64)],
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    cursor: Option<user_placement::empty_data::Cursor>,
) -> Vec<(usize, u64)> {
    let mut inherited = Vec::new();
    let ignore_rodata = cursor.is_some_and(|c| empty_rodata_start_ignored(outsecs, order, (c.arch, c.magic, false)));
    // empty and reach the same output, independent of command-line order.
    for name in [b".text".as_slice(), b".rodata", b".data"] {
        if name == b".rodata" && ignore_rodata {
            continue;
        }
        let Some(address) = starts.iter().find_map(|(n, at)| (n.as_bytes() == name).then_some(*at)) else {
            continue;
        };
        if outsecs.iter().any(|s| s.name.as_ref() == name && s.size != 0) {
            continue;
        }
        let statement = default_order(name, 0, 0);
        if let Some(position) = order.iter().position(|&id| {
            let section = &outsecs[id];
            section.size != 0
                && section.flags & bald_elf_types::SHF_ALLOC != 0
                && default_order(&section.name, section.flags, section.sh_type) >= statement
        }) {
            let successor = &outsecs[order[position]];
            if default_order(&successor.name, successor.flags, successor.sh_type) == statement {
                // Same-class orphans outlive the removed empty statement;
                // its explicit address does not belong to those inputs.
                continue;
            }
            let address = if name == b".rodata" && outsecs[order[position]].flags & SHF_WRITE != 0 {
                cursor.map_or(address, |cursor| cursor.bounds(address, bald_elf_types::PF_R, 1).0)
            } else {
                address
            };
            inherited.retain(|&(previous, _)| previous != position);
            inherited.push((position, address));
        }
    }
    inherited
}
/// An empty readonly description does not displace a later real readonly output.
#[cold]
pub fn empty_rodata_start_ignored(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    (arch, magic, headerless): (Arch, Magic, bool),
) -> bool {
    if magic != Magic::Normal
        || headerless
        || !matches!(arch, Arch::X86 | Arch::X86_64)
        || outsecs.iter().any(|s| s.name.as_ref() == b".rodata" && s.size != 0)
    {
        return false;
    }
    let statement = default_order(b".rodata", 0, 0);
    order
        .iter()
        .map(|&id| &outsecs[id])
        .find(|s| {
            s.size != 0
                && s.flags & bald_elf_types::SHF_ALLOC != 0
                && default_order(&s.name, s.flags, s.sh_type) >= statement
        })
        .is_some_and(|s| s.flags & SHF_WRITE == 0)
}
pub fn is_relro(name: &[u8], flags: u64, now: bool) -> bool {
    flags & SHF_TLS != 0
        || matches!(
            name,
            b".preinit_array"
                | b".init_array"
                | b".fini_array"
                | b".ctors"
                | b".dtors"
                | b".jcr"
                | b".dynamic"
                | b".got"
                | b".toc"
                | b".got2"
                | b".data.rel.ro"
                | b".bss.rel.ro"
        )
        || (now
            && (name == b".got.plt"
                || (matches!(name, b".plt" | b".iplt") && flags & (SHF_WRITE | SHF_EXECINSTR) == SHF_WRITE)))
}
pub fn in_relro(section: &OutputSection, now: bool) -> bool {
    in_relro_for(section, now, false)
}
pub fn in_relro_for(section: &OutputSection, now: bool, lld: bool) -> bool {
    (lld || !matches!(section.name.as_ref(), b".toc" | b".got2") || section.rank == 34)
        && section.flags & SHF_WRITE != 0
        && (now || !section.inputs.lazy_binding_slots())
        && !(section.flags & SHF_TLS != 0 && section.is_nobits())
        && (is_relro(&section.name, section.flags, now)
            || !lld && section.rank == 34 && matches!(section.name.as_ref(), b".opd" | b".toc1")
            || !lld && now && matches!(section.name.as_ref(), b".igot" | b".igot.plt")
            || !lld && section.name.as_ref() == b".got.plt" && !section.inputs.lazy_binding_slots()
            || lld
                && (matches!(
                    section.sh_type,
                    bald_elf_types::SHT_INIT_ARRAY | bald_elf_types::SHT_FINI_ARRAY | bald_elf_types::SHT_PREINIT_ARRAY
                ) || section.name.as_ref() == b".eh_frame"))
}
pub struct BuiltinLayout<'a, 'opts> {
    pub outsecs: &'a mut [OutputSection],
    pub order: &'a [OutputSectionId],
    pub segments: &'a mut Vec<Segment>,
    pub section_start: &'opts [(String, u64)],
    pub control: &'opts LayoutControl,
    pub arch: Arch,
    pub magic: Magic,
    pub now: bool,
    /// Reserved generated .got.plt bytes protected before lazy slots.
    pub got_plt_header: u64,
    /// INSERT address replay keeps GNU's default-script segment boundaries.
    pub script_addresses: Option<&'opts [Option<u64>]>,
    pub scriptless: bool,
    /// Image base, lowered when explicit starts move headers below it.
    pub base: &'a mut u64,
    pub page: u64,
    /// GNU default-script BSS end alignment; zero for replacing/INSERT scripts and LLD.
    pub bss_word: u64,
    pub relro_enabled: bool,
    /// No headers lead the first segment (a raw image).
    pub headerless: bool,
    /// The padding between segments (`-z separate-*`).
    pub separate: SeparateCode,
    /// The headers get a LOAD of their own (see `headers_apart`).
    pub headers_apart: bool,
    /// GNU raw-image RELRO starts and ends on data-segment pages.
    pub ld_relro: bool,
    pub gnu_insert: Option<&'opts bald_script_sections::Sections>,
    pub vaddr: &'a mut u64,
    pub off: &'a mut u64,
    pub relro_start: &'a mut Option<u64>,
    pub relro_end: &'a mut u64,
}
pub fn layout_reusing(inputs: BuiltinLayout<'_, '_>, session: Option<&bald_relink_reuse::Session>) -> Result<()> {
    let BuiltinLayout {
        outsecs,
        order,
        segments,
        section_start,
        control,
        magic,
        arch,
        now,
        got_plt_header,
        script_addresses,
        scriptless,
        base,
        page,
        bss_word,
        relro_enabled,
        headerless,
        separate,
        headers_apart,
        ld_relro,
        gnu_insert,
        vaddr,
        off,
        relro_start,
        relro_end,
    } = inputs;
    let got_plt_header = if !control.ld_lld
        && !now
        && relro_enabled
        && magic == Magic::Normal
        && !section_start.iter().any(|(name, _)| name == ".got.plt")
    {
        got_plt_header
    } else {
        0
    };
    let page = if headerless && control.ld_lld { 1 } else { page };
    let bss = (bss_word != 0).then(|| outsecs.iter().position(|s| s.name.as_ref() == b".bss" && s.size != 0)).flatten();
    let bss_size = bss.map_or(0, |id| outsecs[id].size);
    let data_start =
        gnu_insert.filter(|_| magic == Magic::Normal).and_then(|script| insert_data_position(script, outsecs, order));
    let requested =
        user_placement::segment_addresses(control, segments, outsecs, order, page, separate != SeparateCode::Off);
    let relative = |section: &OutputSection| {
        script_addresses.is_some()
            && gnu_insert.is_some_and(|script| {
                section.script_index().is_none_or(|ci| bald_script_inserts::relative_address(script, ci))
            })
    };
    let inherited = if scriptless && !control.ld_lld && gnu_insert.is_none() && !section_start.is_empty() {
        empty_starts_with_cursor(
            section_start,
            outsecs,
            order,
            (magic == Magic::Normal && !headerless && matches!(arch, Arch::X86 | Arch::X86_64))
                .then_some(user_placement::empty_data::Cursor { arch, magic, separate, page, common_page: page }),
        )
    } else {
        Vec::new()
    };
    let placed: Vec<Option<u64>> = (0..segments.len())
        .map(|seg_idx| {
            let first_name = &outsecs[order[segments[seg_idx].first].index()].name;
            script_addresses
                .and_then(|addresses| {
                    addresses
                        .get(order[segments[seg_idx].first].index())
                        .copied()
                        .flatten()
                        .filter(|_| !relative(&outsecs[order[segments[seg_idx].first]]))
                })
                .or_else(|| {
                    section_start.iter().find_map(|(name, addr)| {
                        if !control.ld_lld && outsecs[order[segments[seg_idx].first]].inputs.unique() {
                            return None;
                        }
                        (name.as_bytes() == first_name.as_ref()).then_some(*addr)
                    })
                })
                .or_else(|| {
                    inherited
                        .iter()
                        .find_map(|&(position, address)| (position == segments[seg_idx].first).then_some(address))
                })
                .or_else(|| {
                    let &(_, addr, _) = requested.iter().find(|(i, _, _)| *i == seg_idx)?;
                    Some(addr)
                })
        })
        .collect();
    let address_first = control.ld_lld && scriptless && placed.first().is_some_and(Option::is_some);
    let separate = if address_first && control.separate_code.is_none() { SeparateCode::Off } else { separate };
    let detached: Vec<bool> = (0..segments.len())
        .map(|seg_idx| {
            !address_first
                && !(script_addresses.is_some() && outsecs[order[segments[seg_idx].first]].script_index().is_some())
                && placed[seg_idx].is_some()
                && orphan_placement(&outsecs[order[segments[seg_idx].first].index()].name, section_start)
        })
        .collect();
    let low: Vec<bool> =
        (0..segments.len()).map(|i| detached[i] && placed[i].is_some_and(|addr| addr < *base)).collect();
    // Keep section addresses, but make the header mapping page congruent.
    if !control.ld_lld && !headerless && magic == Magic::Normal && scriptless {
        let skew = *base & (page - 1);
        *base -= skew;
        *off += skew;
    }
    // The lowest named paged LOAD carries headers below the base.
    let (initial_vaddr, initial_off) = (*vaddr, *off);
    let named_low = (!headerless && magic == Magic::Normal && !low.contains(&true))
        .then(|| named_low_segment(&placed, &detached, *base))
        .flatten()
        .filter(|&(addr, _)| align_up(initial_off, page) + (addr & (page - 1)) <= addr)
        .map(|(_, i)| i);
    let mut rotation = named_low.map(|first| (first, true));
    let (initial_base, initial_relro) = (*base, (*relro_start, *relro_end));
    // Unpaged headers stay unmapped except for dynamic LLD images.
    let raw_lld = headerless && control.ld_lld;
    let compact = if control.ld_lld {
        raw_lld
            || magic == Magic::NMagic
            || magic == Magic::OMagic && !(outsecs.iter()).any(|s| matches!(&s.name[..], b".interp" | b".dynamic"))
    } else {
        magic != Magic::Normal
    };
    let headers_taken = 'attempt: loop {
        let visits: Vec<usize> = match rotation {
            Some((first, _)) => (first..segments.len()).chain(0..first).collect(),
            None => (0..segments.len())
                .filter(|&i| low[i])
                .chain((0..segments.len()).filter(|&i| !low[i] && !(i == 0 && detached[i])))
                .chain((detached.first() == Some(&true) && !low[0]).then_some(0))
                .collect(),
        };
        (*vaddr, *off, *base) = (initial_vaddr, initial_off, initial_base);
        (*relro_start, *relro_end) = initial_relro;
        let mut headers_taken = address_first && !headerless
            || !control.ld_lld && placed.iter().flatten().any(|&addr| addr < align_up(initial_off, page));
        let mut resume = false;
        let mut prev_flags = 0;
        let mut previous_inserted = false;
        let mut data_placed = false;
        for (visit, &seg_idx) in visits.iter().enumerate() {
            let before = (*vaddr, prev_flags);
            let inserted_before = previous_inserted;
            let script_segment = script_addresses.is_some()
                && !control.ld_lld
                && order[segments[seg_idx].first..=segments[seg_idx].last]
                    .iter()
                    .all(|id| outsecs[*id].script_index().is_some());
            let flags = segments[seg_idx].flags;
            if address_first && visit > 0 && placed[seg_idx].is_none() {
                let alignment = outsecs[order[segments[seg_idx].first]].align.max(1);
                *vaddr = checked_align_up(*vaddr, alignment).ok_or_else(|| {
                    bald_error::implementation::missing("section segment address alignment overflows")
                })?;
                *off = checked_align_up(*off, alignment)
                    .ok_or_else(|| bald_error::implementation::missing("section segment file alignment overflows"))?;
            }
            if !headers_taken && headers_apart && placed[seg_idx].is_none() {
                headers_taken = true;
                *vaddr = align_up(*vaddr, page);
                *off = align_up(*off, page);
            }
            if seg_idx == 0 && rotation.is_some_and(|(_, restore)| restore) {
                // Back from the low sections, the image goes on right after the headers in memory.
                *vaddr = initial_vaddr;
                if !control.ld_lld && magic == Magic::Normal && separate != SeparateCode::Off && flags & PF_X != 0 {
                    *vaddr = align_up(*vaddr, page);
                }
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            } else if std::mem::take(&mut resume) {
                // Back from the headers' orphan, the image goes on right after the headers in memory.
                if !control.ld_lld && magic == Magic::Normal && separate != SeparateCode::Off && flags & PF_X != 0 {
                    *vaddr = align_up(*vaddr, page);
                }
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            } else if visit == 0
                && headerless
                && !control.ld_lld
                && magic == Magic::Normal
                && separate != SeparateCode::Off
                && flags & PF_X != 0
                && placed[seg_idx].is_none()
            {
                *vaddr = align_up(*vaddr, page);
            } else if visit > 0
                && !(magic != Magic::Normal
                    || control.ld_lld && raw_lld
                    || script_segment
                    || previous_inserted && prev_flags == flags)
            {
                (*vaddr, *off) = user_placement::next_segment_start(separate, prev_flags, flags, *vaddr, *off, page)
                    .ok_or_else(|| bald_error::implementation::missing("LOAD segment address overflows"))?;
            }
            if !script_segment {
                prev_flags = flags;
            }
            previous_inserted = script_segment;
            let seg = &segments[seg_idx];
            if ld_relro && gnu_insert.is_none() && seg.flags & PF_W != 0 && !data_placed {
                data_placed = true;
                *vaddr = relro_base(
                    outsecs,
                    &order[seg.first..=seg.last],
                    align_up(before.0, page),
                    page,
                    (now, got_plt_header),
                    None,
                );
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            }
            if data_start == Some(seg.first) {
                *vaddr = insert_data_base(
                    outsecs,
                    &order[seg.first..],
                    before.0,
                    page,
                    (now, got_plt_header),
                    relro_enabled,
                    gnu_insert.unwrap(),
                );
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            }
            let placed_addr = placed[seg_idx];
            let detached = detached[seg_idx];
            if let Some(addr) = placed_addr
                && !detached
                && !headerless
                && !headers_taken
                && magic == Magic::Normal
                && seg_idx > 0
                && placed[..seg_idx].iter().all(Option::is_none)
                && addr >= *base
                && addr >= initial_off
            {
                let delta = align_up(before.0, page).saturating_sub(addr & !(page - 1));
                if delta > *base && rotation.is_none() && align_up(initial_off, page) + (addr & (page - 1)) <= addr {
                    rotation = Some((seg_idx, false));
                    continue 'attempt;
                }
                if delta > 0 && delta <= *base {
                    lower(outsecs, order, &mut segments[..seg_idx], delta, relro_start, relro_end);
                    *base -= delta;
                }
            }
            let shared_offset = placed_addr
                .filter(|_| magic == Magic::Normal && !headerless)
                .and_then(|addr| shared_page_offset(segments, &visits[..visit], addr, page));
            let seg = &mut segments[seg_idx];
            // The lowest placed first segment carries the headers below its code.
            let placed_first = !address_first
                && visit == 0
                && seg_idx == 0
                && !detached
                && placed_addr.is_some_and(|addr| placed.iter().flatten().all(|&other| other >= addr));
            // Explicit unpaged starts leave headers unmapped and file bytes compact.
            let unpaged = placed_first && !headerless && magic != Magic::Normal;
            let lld_carrier = address_first && visit == 0 && !headers_apart && !headerless && !compact;
            if let Some(addr) = placed_addr {
                let in_page = addr & (page - 1);
                *off = if lld_carrier {
                    addr.checked_sub(*base).ok_or_else(|| {
                        bald_error::implementation::missing(
                            "section address is smaller than image base; specify --image-base",
                        )
                    })?
                } else if control.ld_lld && addr >= *base + initial_off && addr / page == *base / page {
                    addr - *base
                } else if let Some(offset) = shared_offset {
                    offset
                } else if magic != Magic::Normal {
                    let alignment = if unpaged {
                        order[seg.first..=seg.last].iter().map(|id| outsecs[*id].align.max(1)).max().unwrap_or(1)
                    } else {
                        page
                    };
                    *off + (addr.wrapping_sub(*off) & (alignment - 1))
                } else if placed_first && !headerless && in_page >= *off {
                    in_page
                } else {
                    align_up(*off, page) + in_page
                };
                *vaddr = addr;
            }
            let takes_headers = visit == 0
                && (low[seg_idx] || rotation.is_some_and(|(first, _)| first == seg_idx) || placed_first && !unpaged)
                && !headerless
                && *off <= *vaddr;
            if takes_headers {
                headers_taken = true;
                resume = low[seg_idx];
                *base = *vaddr - *off;
            }
            // An explicit low address may leave no unsigned address for headers. Keep them unmapped instead of letting a later LOAD carry them.
            if placed_first && !takes_headers && *vaddr < *off {
                headers_taken = true;
            }
            // Apart, the headers' own LOAD maps them below the code instead.
            let carrier = placed_first || named_low == Some(seg_idx);
            let leads_headers = lld_carrier
                || !compact
                    && (takes_headers && !(headers_apart && carrier)
                        || (placed_addr.is_none() && !headerless && !headers_taken));
            if leads_headers {
                headers_taken = true;
            }
            let align_first = address_first || !control.ld_lld && magic == Magic::Normal;
            if align_first && !leads_headers && (control.ld_lld || placed_addr.is_none()) {
                let alignment = outsecs[order[seg.first]].align.max(1);
                let aligned = align_up(*vaddr, alignment);
                *off += if control.ld_lld || alignment <= page { aligned - *vaddr } else { 0 };
                *vaddr = aligned;
            }
            let widest = order[seg.first..=seg.last].iter().map(|section| outsecs[*section].align).max().unwrap_or(1);
            if magic == Magic::Normal && widest > page && !leads_headers {
                *off += vaddr.wrapping_sub(*off) & (widest - 1);
            }
            let (seg_vaddr, seg_off) = if leads_headers { (*base, 0) } else { (*vaddr, *off) };
            seg.vaddr = seg_vaddr;
            seg.paddr = seg_vaddr;
            seg.offset = seg_off;
            seg.align = if magic != Magic::Normal {
                widest
            } else if magic == Magic::Normal {
                if seg_vaddr.wrapping_sub(seg_off) & widest.wrapping_sub(1) == 0 { widest } else { page }
            } else {
                0
            };
            let mut prev_relro = false;
            let mut writable_prefix = false;
            let mut wrote_writable = placed_addr.is_some() && outsecs[order[seg.first]].flags & SHF_WRITE != 0;
            let mut tbss_cursor = None;
            for (position, &sec) in order.iter().enumerate().take(seg.last + 1).skip(seg.first) {
                if data_start == Some(position) && position > seg.first {
                    *vaddr = insert_data_base(
                        outsecs,
                        &order[position..],
                        *vaddr,
                        page,
                        (now, got_plt_header),
                        relro_enabled,
                        gnu_insert.unwrap(),
                    );
                    *off = seg_off + (*vaddr - seg_vaddr);
                }
                if (address_first || !control.ld_lld && magic != Magic::Normal)
                    && position > seg.first
                    && let Some(address) = section_start
                        .iter()
                        .find_map(|(name, address)| (name.as_bytes() == outsecs[sec].name.as_ref()).then_some(*address))
                {
                    let gap = address.checked_sub(*vaddr).ok_or_else(|| {
                        bald_error::implementation::missing("explicit section address overlaps an earlier section")
                    })?;
                    if !outsecs[sec].is_nobits() {
                        *off = off.checked_add(gap).ok_or_else(|| {
                            bald_error::implementation::missing("explicit section file offset overflows")
                        })?;
                    }
                    *vaddr = address;
                    wrote_writable |= outsecs[sec].flags & SHF_WRITE != 0;
                }
                if relative(&outsecs[sec])
                    && let Some(address) = script_addresses.and_then(|addresses| addresses[sec.index()])
                {
                    *off += address.saturating_sub(*vaddr);
                    *vaddr = (*vaddr).max(address);
                }
                if magic == Magic::NMagic
                    && !control.ld_lld
                    && !wrote_writable
                    && outsecs[sec].size != 0
                    && outsecs[sec].flags & SHF_WRITE != 0
                    && !(outsecs[sec].flags & SHF_TLS != 0 && outsecs[sec].is_nobits())
                    && (relro_enabled || ld_relro || control.nmagic_relro)
                {
                    let start = vaddr
                        .checked_add(if vaddr.is_multiple_of(page) { 0 } else { page })
                        .ok_or_else(|| bald_error::implementation::missing("NMAGIC data address overflows"))?;
                    let address = relro_base(
                        outsecs,
                        &order[position..=seg.last],
                        start,
                        page,
                        (now, got_plt_header),
                        gnu_insert,
                    );
                    if !outsecs[sec].is_nobits() {
                        *off = off
                            .checked_add(address - *vaddr)
                            .ok_or_else(|| bald_error::implementation::missing("NMAGIC data offset overflows"))?;
                    }
                    *vaddr = address;
                    wrote_writable = true;
                }
                let section = &outsecs[sec];
                let relro = relro_enabled
                    && !raw_lld
                    && gnu_insert.map_or_else(
                        || in_relro_for(section, now, control.ld_lld),
                        |script| insert_relro(script, section, now, outsecs),
                    );
                if control.ld_lld && relro && relro_start.is_none() && writable_prefix {
                    let aligned = align_up(*vaddr, page);
                    *off += aligned - *vaddr;
                    *vaddr = aligned;
                }
                writable_prefix |= section.size != 0 && section.flags & SHF_WRITE != 0;
                let section = &mut outsecs[sec];
                let exact =
                    !control.ld_lld && section_start.iter().any(|(name, _)| name.as_bytes() == section.name.as_ref());
                let prefix = if exact { 0 } else { lazy_header(section, got_plt_header) };
                let prefix_contiguous = prefix != 0 && (relro_start.is_none() || prev_relro && *relro_end == *vaddr);
                if prefix != 0 {
                    // The reserved words end the protected page; only the
                    // following JUMP_SLOT entries remain writable.
                    let end = vaddr
                        .checked_add(prefix)
                        .and_then(|end| checked_align_up(end, page))
                        .ok_or_else(|| bald_error::implementation::missing("lazy GOT header address overflows"))?;
                    let start = end - prefix;
                    *off = off
                        .checked_add(start - *vaddr)
                        .ok_or_else(|| bald_error::implementation::missing("lazy GOT header file offset overflows"))?;
                    *vaddr = start;
                    prev_relro = false;
                }
                if bss == Some(sec.index()) {
                    let start = if exact {
                        *vaddr
                    } else {
                        checked_align_up(*vaddr, section.align)
                            .ok_or_else(|| bald_error::implementation::missing("GNU BSS start alignment overflow"))?
                    };
                    let end = start
                        .checked_add(bss_size)
                        .and_then(|end| checked_align_up(end, bss_word))
                        .ok_or_else(|| bald_error::implementation::missing("GNU BSS end alignment overflow"))?;
                    section.size = end - start;
                }
                let alignment = section.align;
                if exact {
                    section.align = 1;
                }
                bald_layout_builtin_step::place(
                    bald_layout_builtin_step::Step {
                        section: &mut *section,
                        // LLD -n has permission boundaries but no GNU writable-page boundary within a segment.
                        magic: if raw_lld || control.ld_lld && magic == Magic::NMagic { Magic::OMagic } else { magic },
                        page,
                        relro,
                        segment_address: seg_vaddr,
                        segment_offset: seg_off,
                        address: vaddr,
                        offset: off,
                        relro_start,
                        relro_end,
                        previous_relro: &mut prev_relro,
                        wrote_writable: &mut wrote_writable,
                        tbss_cursor: &mut tbss_cursor,
                    },
                    session,
                )
                .ok_or_else(|| {
                    bald_error::implementation::missing_message(format!(
                        "section {} address range overflows u64",
                        String::from_utf8_lossy(&section.name)
                    ))
                })?;
                section.align = alignment;
                if prefix_contiguous {
                    relro_start.get_or_insert(section.addr);
                    *relro_end = section.addr + prefix;
                }
            }
            if prev_relro {
                *vaddr = checked_align_up(*vaddr, page)
                    .ok_or_else(|| bald_error::implementation::missing("RELRO segment address overflows"))?;
            }
            seg.filesz = *off - seg_off;
            seg.memsz = vaddr
                .checked_sub(seg_vaddr)
                .ok_or_else(|| bald_error::implementation::missing("LOAD segment address wraps"))?;
            if detached {
                (*vaddr, prev_flags) = before;
                previous_inserted = inserted_before;
            }
        }
        break headers_taken;
    };
    if gnu_insert.is_some_and(|script| insert_data_prefix(script, outsecs, order, segments)) {
        *relro_start = None;
        *relro_end = 0;
    }
    if headers_apart {
        if !headers_taken {
            return Err(bald_error::internal("internal error: the headers' planned LOAD found no headers to map"));
        }
        // No sections (`first > last`): only the ELF and program headers.
        segments.push(Segment {
            flags: PF_R,
            first: 1,
            last: 0,
            vaddr: *base,
            paddr: *base,
            offset: 0,
            filesz: initial_off,
            memsz: initial_off,
            align: 0,
        });
    }
    // A later explicitly placed section may reuse an earlier file page. Preserve the extent of every segment when the cursor moves backward.
    *off = (*off).max(segments.iter().map(|segment| segment.offset + segment.filesz).max().unwrap_or(0));
    // The loader wants the LOADs in ascending address order, which an orphan placed below the image breaks in layout order.
    segments.sort_by_key(|seg| (address_first && headers_apart && seg.first <= seg.last, seg.vaddr));
    if !headerless && magic == Magic::Normal && script_addresses.is_none() {
        user_placement::check_pages(outsecs, order, segments, page, control.ld_lld)?;
    }
    Ok(())
}
/// Reuse the same file page for a section placed in an already mapped page,
/// provided its bytes do not overwrite the preceding segment's payload.
fn shared_page_offset(segments: &[Segment], visited: &[usize], addr: u64, page: u64) -> Option<u64> {
    visited.iter().rev().find_map(|&index| {
        let segment = &segments[index];
        if addr < segment.vaddr || addr & !(page - 1) >= align_up(segment.vaddr.saturating_add(segment.memsz), page) {
            return None;
        }
        let offset = segment.offset.checked_add(addr - segment.vaddr)?;
        (offset >= segment.offset.checked_add(segment.filesz)?).then_some(offset)
    })
}
pub fn headers_apart(
    segments: &[Segment],
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    (section_start, control, rosegment, scriptless): (&[(String, u64)], &LayoutControl, bool, bool),
    base: u64,
    page: u64,
) -> bool {
    let requested = user_placement::segment_addresses(
        control,
        segments,
        outsecs,
        order,
        page,
        control.separate_code != Some(SeparateCode::Off),
    );
    if !requested.is_empty() && (control.ld_lld || requested.iter().any(|&(_, addr, _)| addr < base)) {
        return false;
    }
    if section_start.is_empty() {
        // lld maps the headers with its first segment, the R+X one under `--no-rosegment`, whatever `-z separate-code` says.
        return (rosegment
            || !control.ld_lld
            || control.xosegment && segments.first().is_some_and(|s| s.flags == PF_X))
            && segments.first().is_some_and(|segment| segment.flags & PF_X != 0);
    }
    if control.ld_lld
        && scriptless
        && let Some(first) = segments.first()
    {
        let section = &outsecs[order[first.first]];
        if section_start.iter().any(|(name, _)| name.as_bytes() == section.name.as_ref()) {
            return first.flags & PF_W != 0 || rosegment && first.flags & PF_X != 0;
        }
    }
    let name = |seg: &Segment| &outsecs[order[seg.first].index()].name;
    let inherited =
        if scriptless && !control.ld_lld { empty_starts(section_start, outsecs, order) } else { Vec::new() };
    let placed: Vec<Option<u64>> = (segments.iter())
        .map(|seg| {
            (section_start.iter()).find_map(|(n, addr)| (n.as_bytes() == name(seg).as_ref()).then_some(*addr)).or_else(
                || inherited.iter().find_map(|&(position, address)| (position == seg.first).then_some(address)),
            )
        })
        .collect();
    let detached: Vec<bool> = (segments.iter().enumerate())
        .map(|(i, seg)| placed[i].is_some() && orphan_placement(name(seg), section_start))
        .collect();
    if !control.ld_lld
        && segments
            .iter()
            .enumerate()
            .find(|(i, _)| !detached[*i])
            .is_some_and(|(i, segment)| segment.flags & PF_X != 0 && placed[i].is_none())
        && placed.iter().flatten().all(|&addr| addr >= base)
    {
        return true;
    }
    if (detached.iter().zip(&placed)).any(|(&d, at)| d && at.is_some_and(|at| at < base)) {
        return false;
    }
    let Some((addr, index)) =
        named_low_segment(&placed, &detached, base).or_else(|| Some((placed.first().copied().flatten()?, 0)))
    else {
        return segments.first().is_some_and(|segment| segment.flags & PF_X != 0);
    };
    // Only sections the image maps count: a --section-start naming none of
    // them places nothing, as in GNU ld.
    let mapped = |n: &str| {
        (segments.iter())
            .flat_map(|seg| &order[seg.first..=seg.last])
            .any(|o| outsecs[*o].name.as_ref() == n.as_bytes())
    };
    segments[index].flags & PF_X != 0
        && addr & !(page - 1) >= page
        && (section_start.iter()).all(|(n, other)| *other >= addr || !mapped(n))
}
fn named_low_segment(placed: &[Option<u64>], detached: &[bool], base: u64) -> Option<(u64, usize)> {
    (1..placed.len())
        .filter(|&i| !detached[i])
        .filter_map(|i| Some((placed[i]?, i)))
        .filter(|&(addr, _)| addr < base)
        .min()
        .filter(|&(addr, _)| placed[0].is_none_or(|first| first > addr))
}
/// An explicitly placed orphan continues layout from its own LOAD segment.
#[inline]
pub fn orphan_placement(name: &[u8], section_start: &[(String, u64)]) -> bool {
    section_start.iter().any(|(n, _)| n.as_bytes() == name) && !bald_script_decls::default_script_section(name)
}
fn lower(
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
/// The sections GNU ld's default script puts between `DATA_SEGMENT_ALIGN`
/// and `DATA_SEGMENT_RELRO_END`.
pub fn is_ld_relro(name: &[u8], flags: u64, now: bool) -> bool {
    is_relro(name, flags, now) || matches!(name, b".tdata" | b".tbss" | b".ctors" | b".dtors" | b".jcr")
}
pub fn in_ld_relro(section: &OutputSection, now: bool) -> bool {
    (!matches!(section.name.as_ref(), b".toc" | b".got2") || section.rank == 34)
        && (now || !section.inputs.lazy_binding_slots())
        && (is_ld_relro(&section.name, section.flags, now)
            || section.rank == 34 && matches!(section.name.as_ref(), b".opd" | b".toc1")
            || now && matches!(section.name.as_ref(), b".igot" | b".igot.plt")
            || section.name.as_ref() == b".got.plt" && !section.inputs.lazy_binding_slots())
}
fn lazy_header(section: &OutputSection, header: u64) -> u64 {
    if header != 0 && has_lazy_header(section) && section.size >= header && header.is_multiple_of(section.align.max(1))
    {
        header
    } else {
        0
    }
}
fn has_lazy_header(section: &OutputSection) -> bool {
    section.name.as_ref() == b".got.plt" && section.script_index().is_none() && section.inputs.lazy_binding_slots()
}
/// Where GNU ld starts a data segment under RELRO
/// (`lang_size_relro_segment_1`): from the page `base`, moved up so the
/// RELRO sections leading `sections` end on a page boundary.
fn relro_base(
    outsecs: &[OutputSection],
    sections: &[OutputSectionId],
    base: u64,
    page: u64,
    (now, got_plt_header): (bool, u64),
    insert: Option<&bald_script_sections::Sections>,
) -> u64 {
    let relro: Vec<&OutputSection> = sections
        .iter()
        .map(|section| &outsecs[*section])
        .take_while(|section| {
            insert.map_or_else(|| in_ld_relro(section, now), |script| insert_relro(script, section, now, outsecs))
        })
        .collect();
    let size = |section: &OutputSection| {
        if section.flags & SHF_TLS != 0 && section.is_nobits() { 0 } else { section.size }
    };
    let end = relro.iter().fold(base, |end, section| {
        checked_align_up(end, section.align.max(1)).unwrap_or(u64::MAX).saturating_add(size(section))
    });
    let next = sections.get(relro.len()).map(|id| &outsecs[*id]);
    let prefix = next.map_or(0, |section| lazy_header(section, got_plt_header));
    if end == base && prefix == 0 {
        return base;
    }
    let desired = if prefix != 0 {
        let section = next.unwrap();
        let start = align_up(end, section.align.max(1));
        let Some(end) = start.checked_add(prefix).and_then(|end| checked_align_up(end, page)) else {
            return base;
        };
        (end - prefix) & !(section.align.max(1) - 1)
    } else {
        checked_align_up(end, page).unwrap_or(u64::MAX)
    };
    relro
        .iter()
        .rev()
        .fold(desired, |desired, section| (desired.saturating_sub(size(section))) & !(section.align.max(1) - 1))
}
pub fn insert_data_position(
    script: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
) -> Option<usize> {
    order.iter().position(|&id| {
        let section = &outsecs[id];
        section.flags & bald_elf_types::SHF_ALLOC != 0 && insert_position(script, section, outsecs).0 >= data_rank()
    })
}
pub fn insert_data_prefix(
    script: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    segments: &[Segment],
) -> bool {
    insert_data_position(script, outsecs, order).is_some_and(|position| {
        segments.iter().any(|segment| segment.first < position && position <= segment.last)
            && order[..position].iter().any(|id| {
                let section = &outsecs[*id];
                section.flags & SHF_WRITE != 0 && !in_relro_for(section, true, false)
            })
    })
}
pub fn insert_position(
    script: &bald_script_sections::Sections,
    section: &OutputSection,
    outsecs: &[OutputSection],
) -> (u16, bool) {
    section
        .script_index()
        .and_then(|ci| {
            inserted_position(script, ci, |name| {
                outsecs
                    .iter()
                    .find(|output| output.script_index().is_none() && output.name.as_ref() == name)
                    .map(|output| default_order(&output.name, output.flags, output.sh_type))
            })
        })
        .unwrap_or_else(|| (default_order(&section.name, section.flags, section.sh_type), true))
}
fn data_rank() -> u16 {
    DATA_START_ORDER
}
fn insert_relro(
    script: &bald_script_sections::Sections,
    section: &OutputSection,
    now: bool,
    outsecs: &[OutputSection],
) -> bool {
    let (rank, after) = insert_position(script, section, outsecs);
    let limit = if now { DATA_ORDER } else { GOT_ORDER };
    !(section.flags & SHF_TLS != 0 && section.is_nobits())
        && (now || !section.inputs.lazy_binding_slots())
        && rank >= data_rank()
        && (rank < limit || rank == limit && (!now || !after))
}
fn insert_data_base(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    previous: u64,
    page: u64,
    (now, got_plt_header): (bool, u64),
    relro: bool,
    script: &bald_script_sections::Sections,
) -> u64 {
    let base = align_up(previous, page);
    if relro && order.iter().any(|id| insert_relro(script, &outsecs[*id], now, outsecs)) {
        relro_base(outsecs, order, base, page, (now, got_plt_header), Some(script))
    } else {
        base + (previous & (page - 1))
    }
}
pub fn insert_perm(rank: u16, after: bool) -> u32 {
    if !after && rank == default_order(b".rodata", 0, 0) {
        return PF_R | PF_X;
    }
    if rank >= data_rank() {
        PF_R | PF_W
    } else if rank >= default_order(b".rodata", 0, 0) {
        PF_R
    } else if rank >= default_order(b".init", 0, 0) {
        PF_R | PF_X
    } else {
        PF_R
    }
}
pub fn has_ld_relro(outsecs: &[OutputSection], now: bool) -> bool {
    outsecs.iter().any(|section| {
        section.flags & bald_elf_types::SHF_ALLOC != 0
            && section.size > 0
            && (in_ld_relro(section, now)
                || matches!(&section.name[..], b".eh_frame" | b".gcc_except_table" | b".exception_ranges"))
    })
}
pub fn has_relro(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    now: bool,
    (lld, script): (bool, Option<&bald_script_sections::Sections>),
) -> bool {
    let insert = script.filter(|script| !lld && script.insert().is_some());
    order.iter().any(|&id| {
        let section = &outsecs[id];
        section.flags & bald_elf_types::SHF_ALLOC != 0
            && section.size > 0
            && (insert
                .map_or_else(|| in_relro_for(section, now, lld), |script| insert_relro(script, section, now, outsecs))
                || !lld && has_lazy_header(section))
    })
}
pub fn has_insert_relro(
    script: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    now: bool,
) -> bool {
    order.iter().any(|&id| {
        let section = &outsecs[id];
        section.flags & bald_elf_types::SHF_ALLOC != 0
            && section.size > 0
            && (insert_relro(script, section, now, outsecs) || has_lazy_header(section))
    })
}
