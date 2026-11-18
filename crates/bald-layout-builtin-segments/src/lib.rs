use anyhow::Result;
use bald_args_elf::Magic;
use bald_arithmetic::{align_up_pow2 as align_up, checked_align_up_pow2 as checked_align_up};
use bald_elf_types::{Arch, PF_R, PF_W, PF_X, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
use bald_layout_control::{LayoutControl, SeparateCode};
use bald_layout_insert_contract as insert_contract;
use bald_layout_insert_contract::{DATA_START_ORDER, default_order, output_position as insert_position};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Segment;
use bald_layout_user_placement as user_placement;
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
    let mut named: Vec<_> =
        starts.iter().filter(|(name, _)| bald_script_decls::default_script_section(name.as_bytes())).collect();
    named.sort_by_key(|(name, _)| default_order(name.as_bytes(), 0, 0));
    for (name, address) in named {
        let address = *address;
        let name = name.as_bytes();
        if name == b".rodata" && ignore_rodata {
            continue;
        }
        if outsecs.iter().any(|s| s.name.as_ref() == name && s.size != 0) {
            continue;
        }
        let statement = default_order(name, 0, 0);
        let ranked = |id: OutputSectionId, below: bool| {
            let section = &outsecs[id];
            section.size != 0
                && section.flags & bald_elf_types::SHF_ALLOC != 0
                && (default_order(&section.name, section.flags, section.sh_type) < statement) == below
        };
        // The successor comes after what the missing one follows, not ahead (2.44's `.lrodata`).
        let after = order.iter().rposition(|&id| ranked(id, true)).map_or(0, |last| last + 1);
        if let Some(position) = order[after..].iter().position(|&id| ranked(id, false)).map(|at| at + after) {
            let successor = &outsecs[order[position]];
            if default_order(&successor.name, successor.flags, successor.sh_type) == statement {
                continue;
            }
            let address =
                if default_order(name, 0, 0) < DATA_START_ORDER && outsecs[order[position]].flags & SHF_WRITE != 0 {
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
pub fn in_relro_for(section: &OutputSection, now: bool, lld: bool) -> bool {
    (lld || !matches!(section.name.as_ref(), b".toc" | b".got2") || section.rank == 34)
        && section.flags & SHF_WRITE != 0
        && (now || !section.inputs.lazy_binding_slots())
        && !(section.flags & SHF_TLS != 0 && section.is_nobits())
        && (is_relro(&section.name, section.flags, now)
            || !lld && section.rank == 34 && matches!(section.name.as_ref(), b".opd" | b".toc1")
            || (now && !lld || section.rank == 34) && matches!(section.name.as_ref(), b".igot" | b".igot.plt")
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
    pub got_plt_header: u64,
    pub script_addresses: Option<&'opts [Option<u64>]>,
    pub scriptless: bool,
    pub base: &'a mut u64,
    pub page: u64,
    pub bss_word: u64,
    pub relro_enabled: bool,
    pub headerless: bool,
    pub separate: SeparateCode,
    pub headers_apart: bool,
    pub ld_relro: bool,
    pub gnu_insert: Option<&'opts bald_script_sections::Sections>,
    pub vaddr: &'a mut u64,
    pub off: &'a mut u64,
    pub relro_start: &'a mut Option<u64>,
    pub relro_end: &'a mut u64,
    /// A RELRO base the region starts at or below (`RelroCycle`).
    pub relro_pin: Option<u64>,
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
        relro_pin,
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
    let data_start = gnu_insert
        .filter(|_| magic == Magic::Normal)
        .and_then(|script| insert_data_position(script, outsecs, order, arch));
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
            (magic == Magic::Normal && matches!(arch, Arch::X86 | Arch::X86_64))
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
    let low = user_placement::low_segments(&placed, &detached, *base, control.ld_lld);
    if !control.ld_lld && !headerless && magic == Magic::Normal && scriptless {
        let skew = *base & (page - 1);
        *base -= skew;
        *off += skew;
    }
    let text_prefix = !control.ld_lld
        && !headerless
        && scriptless
        && magic == Magic::Normal
        && user_placement::embedded_text(outsecs, order, segments, section_start, *base);
    if text_prefix {
        *base = base
            .checked_sub(page)
            .ok_or_else(|| bald_error::implementation::missing("ELF headers need a page below text"))?;
        *off += page;
    }
    let (initial_vaddr, initial_off) = (*vaddr, *off);
    let named_low = (!headerless && magic == Magic::Normal && !low.contains(&true))
        .then(|| user_placement::named_low_segment(&placed, &detached, *base))
        .flatten()
        .filter(|&(addr, _)| align_up(initial_off, page) + (addr & (page - 1)) <= addr)
        .map(|(_, i)| i);
    let mut rotation = named_low.map(|first| (first, true));
    let (initial_base, initial_relro) = (*base, (*relro_start, *relro_end));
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
        let mut headers_taken = text_prefix
            || address_first && !headerless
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
            if visit == 0
                && scriptless
                && !control.ld_lld
                && !headerless
                && magic == Magic::Normal
                && flags & PF_W != 0
                && placed[seg_idx].is_none()
            {
                *vaddr = user_placement::empty_data::Cursor { arch, magic, separate, page, common_page: page }
                    .at(*vaddr, PF_R);
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            }
            if !headers_taken && headers_apart && placed[seg_idx].is_none() {
                headers_taken = true;
                *vaddr = align_up(*vaddr, page);
                *off = align_up(*off, page);
            }
            if seg_idx == 0 && rotation.is_some_and(|(_, restore)| restore) {
                *vaddr = initial_vaddr;
                if !control.ld_lld && magic == Magic::Normal && separate != SeparateCode::Off && flags & PF_X != 0 {
                    *vaddr = align_up(*vaddr, page);
                }
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            } else if std::mem::take(&mut resume) {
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
            if !control.ld_lld
                && (headerless || scriptless)
                && magic == Magic::Normal
                && page == 4096
                && !ld_relro
                && flags & PF_W != 0
                && !data_placed
                && placed[seg_idx].is_none()
                && (headerless || separate == SeparateCode::Off)
            {
                data_placed = true;
                *vaddr =
                    user_placement::empty_data::page_saving_start(outsecs, &order[seg.first..], before.0, *vaddr, page);
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            }
            if ld_relro && gnu_insert.is_none() && seg.flags & PF_W != 0 && !data_placed {
                data_placed = true;
                *vaddr = relro_base(
                    outsecs,
                    &order[seg.first..=seg.last],
                    align_up(before.0, page),
                    page,
                    (now, got_plt_header, arch),
                    None,
                );
                *off += vaddr.wrapping_sub(*off) & (page - 1);
            }
            if data_start == Some(seg.first) {
                *vaddr = insert_data_base(
                    outsecs,
                    &order[seg.first..],
                    (before.0, *vaddr),
                    page,
                    (now, got_plt_header, arch, relro_pin),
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
                && (!headers_taken || scriptless && !control.ld_lld && addr < initial_vaddr)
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
                    user_placement::lower(outsecs, order, &mut segments[..seg_idx], delta, relro_start, relro_end);
                    *base -= delta;
                }
            }
            let shared_offset = placed_addr
                .filter(|_| magic == Magic::Normal && !headerless)
                .and_then(|addr| user_placement::shared_page_offset(segments, &visits[..visit], addr, page));
            let seg = &mut segments[seg_idx];
            let placed_first = !address_first
                && visit == 0
                && seg_idx == 0
                && !detached
                && placed_addr.is_some_and(|addr| placed.iter().flatten().all(|&other| other >= addr));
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
                } else if (placed_first || visit == 0 && low[seg_idx]) && !headerless && in_page >= *off {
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
                *base = *vaddr - *off;
            }
            // Below-image inputs never consume the original image cursor.
            resume |= low[seg_idx];
            if placed_first && !takes_headers && *vaddr < *off {
                headers_taken = true;
            }
            let carrier = placed_first || named_low == Some(seg_idx) || low[seg_idx];
            let leads_headers = lld_carrier
                || !compact
                    && (takes_headers && !(headers_apart && carrier)
                        || (placed_addr.is_none() && !headerless && !headers_taken));
            if leads_headers {
                headers_taken = true;
            }
            let align_first = address_first || !control.ld_lld && magic == Magic::Normal;
            if align_first && !leads_headers && (control.ld_lld || placed_addr.is_none()) {
                let alignment = insert_contract::packing_alignment(gnu_insert, &outsecs[order[seg.first]]).max(1);
                let aligned = vaddr
                    .checked_next_multiple_of(alignment)
                    .ok_or_else(|| anyhow::anyhow!("section input alignment overflows address space"))?;
                *off += if control.ld_lld || alignment <= page { aligned - *vaddr } else { 0 };
                *vaddr = aligned;
            }
            let widest = order[seg.first..=seg.last]
                .iter()
                .map(|section| insert_contract::packing_alignment(gnu_insert, &outsecs[*section]))
                .max()
                .unwrap_or(1);
            if magic == Magic::Normal && widest > page && !leads_headers {
                *off += vaddr.wrapping_sub(*off) & (widest - 1);
            }
            let (seg_vaddr, seg_off) = if text_prefix && visit == 0 {
                if headers_apart { (initial_base + page, page) } else { (initial_base, 0) }
            } else if leads_headers {
                (*base, 0)
            } else {
                (*vaddr, *off)
            };
            seg.vaddr = seg_vaddr;
            seg.paddr = seg_vaddr;
            seg.offset = seg_off;
            seg.align = if magic != Magic::Normal || seg_vaddr.wrapping_sub(seg_off) & widest.wrapping_sub(1) == 0 {
                widest
            } else {
                page
            };
            let mut prev_relro = false;
            let mut writable_prefix = false;
            let mut wrote_writable = placed_addr.is_some() && outsecs[order[seg.first]].flags & SHF_WRITE != 0;
            let mut tbss_cursor = None;
            let mut prefix_end = None;
            for (position, &sec) in order.iter().enumerate().take(seg.last + 1).skip(seg.first) {
                if data_start == Some(position) && position > seg.first {
                    *vaddr = insert_data_base(
                        outsecs,
                        &order[position..],
                        (*vaddr, align_up(*vaddr, page) + (*vaddr & (page - 1))),
                        page,
                        (now, got_plt_header, arch, relro_pin),
                        relro_enabled,
                        gnu_insert.unwrap(),
                    );
                    *off = seg_off + (*vaddr - seg_vaddr);
                }
                if text_prefix && outsecs[sec].name.as_ref() == b".text" {
                    prefix_end = Some((*vaddr, *off));
                    user_placement::place_embedded_text(
                        &outsecs[sec],
                        initial_base + page,
                        outsecs[order[seg.first]].addr,
                        (seg_vaddr, seg_off),
                        vaddr,
                        off,
                    )?;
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
                    if prev_relro
                        && *relro_end == *vaddr
                        && gnu_insert.is_some_and(|script| insert_relro(script, &outsecs[sec], (now, arch), outsecs))
                    {
                        *relro_end = (*vaddr).max(address);
                    }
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
                        (now, got_plt_header, arch),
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
                let relro = (relro_enabled || ld_relro)
                    && !raw_lld
                    && gnu_insert.map_or_else(
                        || in_relro_for(section, now, control.ld_lld),
                        |script| insert_relro(script, section, (now, arch), outsecs),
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
                let removed_label = insert_contract::empty_label(gnu_insert, section);
                bald_layout_builtin_step::place_label(
                    bald_layout_builtin_step::Step {
                        section: &mut *section,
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
                    removed_label,
                )
                .ok_or_else(|| {
                    bald_error::implementation::missing_message(format!(
                        "section {} address range overflows u64",
                        String::from_utf8_lossy(&section.name)
                    ))
                })?;
                section.align = alignment;
                if !control.ld_lld && section.flags & SHF_TLS != 0 && section.is_nobits() {
                    let aligned = align_up(*vaddr, if exact { 1 } else { alignment });
                    if prev_relro && *relro_end == *vaddr {
                        *relro_end = aligned;
                    }
                    *vaddr = aligned;
                }
                if prefix_contiguous {
                    relro_start.get_or_insert(section.addr);
                    *relro_end = section.addr + prefix;
                }
            }
            if let Some((address, offset)) = prefix_end {
                *vaddr = (*vaddr).max(address);
                *off = (*off).max(offset);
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
    if gnu_insert.is_some_and(|script| insert_data_prefix(script, outsecs, order, segments, arch)) {
        *relro_start = None;
        *relro_end = 0;
    }
    if headers_apart {
        if !headers_taken {
            return Err(bald_error::internal("internal error: the headers' planned LOAD found no headers to map"));
        }
        segments.push(Segment {
            flags: PF_R,
            first: 1,
            last: 0,
            vaddr: *base,
            paddr: *base,
            offset: 0,
            filesz: initial_off - if text_prefix { page } else { 0 },
            memsz: initial_off - if text_prefix { page } else { 0 },
            align: 0,
        });
    }
    *off = (*off).max(segments.iter().map(|segment| segment.offset + segment.filesz).max().unwrap_or(0));
    segments.sort_by_key(|seg| (address_first && headers_apart && seg.first <= seg.last, seg.vaddr));
    if !headerless && magic == Magic::Normal && script_addresses.is_none() {
        user_placement::check_pages(outsecs, order, segments, page, control.ld_lld)?;
    }
    Ok(())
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
    if let Some(index) = user_placement::low_segments(&placed, &detached, base, control.ld_lld).iter().position(|&l| l)
    {
        return !control.ld_lld && segments[index].flags & PF_X != 0 && placed[index].unwrap() & !(page - 1) >= page;
    }
    let Some((addr, index)) = user_placement::named_low_segment(&placed, &detached, base)
        .or_else(|| Some((placed.first().copied().flatten()?, 0)))
    else {
        return segments.first().is_some_and(|segment| segment.flags & PF_X != 0);
    };
    let mapped = |n: &str| {
        (segments.iter())
            .flat_map(|seg| &order[seg.first..=seg.last])
            .any(|o| outsecs[*o].name.as_ref() == n.as_bytes())
    };
    segments[index].flags & PF_X != 0
        && addr & !(page - 1) >= page
        && (section_start.iter()).all(|(n, other)| *other >= addr || !mapped(n))
}
#[inline]
pub fn orphan_placement(name: &[u8], section_start: &[(String, u64)]) -> bool {
    section_start.iter().any(|(n, _)| n.as_bytes() == name) && !bald_script_decls::default_script_section(name)
}
pub fn is_ld_relro(name: &[u8], flags: u64, now: bool) -> bool {
    is_relro(name, flags, now) || matches!(name, b".tdata" | b".tbss" | b".ctors" | b".dtors" | b".jcr")
}
pub fn in_ld_relro(section: &OutputSection, now: bool) -> bool {
    (!matches!(section.name.as_ref(), b".toc" | b".got2") || section.rank == 34)
        && (now || !section.inputs.lazy_binding_slots())
        && (is_ld_relro(&section.name, section.flags, now)
            || section.rank == 34 && matches!(section.name.as_ref(), b".opd" | b".toc1")
            || (now || section.rank == 34) && matches!(section.name.as_ref(), b".igot" | b".igot.plt")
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
fn relro_base(
    outsecs: &[OutputSection],
    sections: &[OutputSectionId],
    base: u64,
    page: u64,
    (now, got_plt_header, arch): (bool, u64, Arch),
    insert: Option<&bald_script_sections::Sections>,
) -> u64 {
    // TLS NOBITS overlays the process image; it cannot end its RELRO run.
    let relro: Vec<&OutputSection> = sections
        .iter()
        .map(|section| &outsecs[*section])
        .take_while(|section| {
            section.flags & SHF_TLS != 0 && section.is_nobits()
                || insert.map_or_else(
                    || in_ld_relro(section, now),
                    |script| insert_relro(script, section, (now, arch), outsecs),
                )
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
    relro.iter().rev().fold(desired, |desired, section| {
        if section.flags & SHF_TLS != 0 && section.is_nobits() {
            desired
        } else {
            (desired.saturating_sub(size(section))) & !(section.align.max(1) - 1)
        }
    })
}
pub fn insert_data_position(
    script: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    arch: Arch,
) -> Option<usize> {
    order.iter().position(|&id| {
        let section = &outsecs[id];
        section.flags & bald_elf_types::SHF_ALLOC != 0
            && insert_position(script, section, outsecs, arch).0 >= DATA_START_ORDER
    })
}
pub fn insert_data_prefix(
    script: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    segments: &[Segment],
    arch: Arch,
) -> bool {
    insert_data_position(script, outsecs, order, arch).is_some_and(|position| {
        segments.iter().any(|segment| segment.first < position && position <= segment.last)
            && order[..position].iter().any(|id| {
                let section = &outsecs[*id];
                section.size != 0 && section.flags & SHF_WRITE != 0 && !in_relro_for(section, true, false)
            })
    })
}

fn insert_relro(
    script: &bald_script_sections::Sections,
    section: &OutputSection,
    (now, arch): (bool, Arch),
    outsecs: &[OutputSection],
) -> bool {
    let eager_ppc64_plt = now && arch.is_ppc64() && section.name.as_ref() == b".plt";
    let now = bald_layout_insert_contract::relro_now(arch, now);
    !(section.flags & SHF_TLS != 0 && section.is_nobits())
        && (now || eager_ppc64_plt || !section.inputs.lazy_binding_slots())
        && bald_layout_insert_contract::relro_position(arch, now, insert_position(script, section, outsecs, arch))
}
fn insert_data_base(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    (previous, current): (u64, u64),
    page: u64,
    (now, got_plt_header, arch, pin): (bool, u64, Arch, Option<u64>),
    relro: bool,
    script: &bald_script_sections::Sections,
) -> u64 {
    let base = align_up(previous, page);
    if relro && order.iter().any(|id| insert_relro(script, &outsecs[*id], (now, arch), outsecs)) {
        relro_base(outsecs, order, base, page, (now, got_plt_header, arch), Some(script)).min(pin.unwrap_or(u64::MAX))
    } else {
        current
    }
}
pub fn insert_perm(rank: u16, after: bool) -> u32 {
    if !after && rank == default_order(b".rodata", 0, 0) {
        return PF_R | PF_X;
    }
    if rank >= DATA_START_ORDER {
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
    (lld, script, arch): (bool, Option<&bald_script_sections::Sections>, Arch),
) -> bool {
    let insert = script.filter(|script| !lld && script.insert().is_some());
    order.iter().any(|&id| {
        let section = &outsecs[id];
        section.flags & bald_elf_types::SHF_ALLOC != 0
            && section.size > 0
            && (insert.map_or_else(
                || in_relro_for(section, now, lld),
                |script| insert_relro(script, section, (now, arch), outsecs),
            ) || !lld && has_lazy_header(section))
    })
}
pub fn has_insert_relro(
    script: &bald_script_sections::Sections,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    (now, arch): (bool, Arch),
) -> bool {
    order.iter().any(|&id| {
        let section = &outsecs[id];
        section.flags & bald_elf_types::SHF_ALLOC != 0
            && section.size > 0
            && (insert_relro(script, section, (now, arch), outsecs) || has_lazy_header(section))
    })
}
