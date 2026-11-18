use anyhow::Result;
use bald_address_domains::{FileOffset, Lma};
use bald_arithmetic::align_up_pow2 as align_up;
use bald_elf_types::{Arch, PF_R, PF_W, PF_X, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_NOTE};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Segment, TCB_SIZE_AARCH64};
use bald_layout_types::TlsInfo;
/// Share the GNU empty-readonly no-op rule with reserved-symbol preparation.
#[cold]
pub fn empty_rodata_start_ignored(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    policy: (Arch, bald_args_elf::Magic, bool),
) -> bool {
    bald_layout_builtin_segments::empty_rodata_start_ignored(outsecs, order, policy)
}
#[expect(clippy::too_many_arguments, reason = "segment construction keeps independent layout policies explicit")]
pub fn build_load_segments(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    (magic, arch, headerless): (bald_args_elf::Magic, Arch, bool),
    rosegment: bool,
    page: u64,
    section_start: &[(String, u64)],
    (execute_only, lld, xosegment): (bool, bool, bool),
    (scripted, gnu_insert, scriptless, base): (bool, Option<&bald_script_sections::Sections>, bool, u64),
) -> (Vec<Segment>, bool) {
    let filtered_starts = (!lld
        && scriptless
        && section_start.iter().any(|(name, _)| name == ".rodata")
        && empty_rodata_start_ignored(outsecs, order, (arch, magic, headerless)))
    .then(|| section_start.iter().filter(|(name, _)| name != ".rodata").cloned().collect::<Vec<_>>());
    let section_start = filtered_starts.as_deref().unwrap_or(section_start);
    // LLD always honors an input's execute-only guarantee. Its legacy
    // --[no-]xosegment spelling does not change PURECODE permissions.
    let xosegment = xosegment || lld;
    let one_segment = magic == bald_args_elf::Magic::OMagic || !lld && magic == bald_args_elf::Magic::NMagic;
    let inherited = if !lld && scriptless && !section_start.is_empty() {
        bald_layout_builtin_segments::empty_starts(section_start, outsecs, order)
    } else {
        Vec::new()
    };
    let text_at_base = !lld
        && scriptless
        && !headerless
        && magic == bald_args_elf::Magic::Normal
        && section_start.iter().any(|(name, at)| name == ".text" && *at == base);
    let mut segments: Vec<Segment> = Vec::new();
    let mut after_orphan = false;
    if !scripted {
        let mut segment_perm = PF_R;
        for (pos, &i) in order.iter().enumerate() {
            // Non-alloc sections (a strict suffix, by rank) join no segment.
            if outsecs[i].flags & SHF_ALLOC == 0
                || !lld && magic == bald_args_elf::Magic::NMagic && outsecs[i].size == 0
                || !lld
                    && scriptless
                    && outsecs[i].size == 0
                    && section_start.iter().any(|(name, _)| name.as_bytes() == outsecs[i].name.as_ref())
            {
                continue;
            }
            // Without a read-only segment, read-only sections share code's LOAD; one that merges with no code stays R (GNU ld, lld).
            let mut perm = outsecs[i].perm_for(lld);
            if lld && !xosegment && perm == PF_X {
                perm |= PF_R;
            }
            if magic == bald_args_elf::Magic::OMagic && perm & PF_X != 0 {
                perm |= PF_W;
            }
            let grouping_perm = gnu_insert.filter(|_| outsecs[i].script_index().is_some()).map_or(perm, |script| {
                let (rank, after) = bald_layout_insert_contract::output_position(script, &outsecs[i], outsecs, arch);
                if bald_layout_insert_contract::empty_load_permissions(Some(script), &outsecs[i]) {
                    perm = 0;
                }
                bald_layout_builtin_segments::insert_perm(rank, after)
            });
            // A section placed by hand starts its own LOAD segment even when its permissions match the previous one.
            let name = &outsecs[i].name;
            let placed = section_start.iter().any(|(n, _)| n.as_bytes() == name.as_ref())
                || inherited.iter().any(|&(position, _)| position == pos);
            let coalesce_text = text_at_base
                && name.as_ref() == b".text"
                && bald_layout_user_placement::coalesce_text_prefix(&mut segments, outsecs, order, section_start);
            let resumes = std::mem::replace(
                &mut after_orphan,
                !lld && bald_layout_builtin_segments::orphan_placement(name, section_start),
            );
            if one_segment {
                let after_bss = gnu_insert.is_some()
                    && !bald_layout_insert_contract::empty_marker(gnu_insert, &outsecs[i])
                    && !outsecs[i].is_nobits()
                    && segments.last().is_some_and(|segment| {
                        let previous = &outsecs[order[segment.last]];
                        previous.is_nobits() && previous.flags & SHF_TLS == 0
                    });
                match segments.last_mut() {
                    Some(seg) if !after_bss && (!placed || lld && scriptless) && !resumes => {
                        seg.last = pos;
                        seg.flags |= perm;
                    }
                    _ => segments.push(empty_segment(perm, pos)),
                }
                continue;
            }
            // File contents after a NOBITS section start a LOAD of their own, as in lld: the segment's file image cannot skip the
            // zero-filled tail (`.ldata` after `.bss`).
            let after_bss = segments.last().is_some_and(|seg| {
                let prev = &outsecs[order[seg.last].index()];
                prev.is_nobits()
                    && !bald_layout_insert_contract::empty_marker(gnu_insert, &outsecs[i])
                    && prev.flags & SHF_TLS == 0
                    && !outsecs[i].is_nobits()
                    && !(gnu_insert.is_some()
                        && (outsecs[i].script_index().is_some() || prev.script_index().is_some())
                        && (prev.addr + prev.size.saturating_sub(1)) / page.max(1) == outsecs[i].addr / page.max(1)
                        && gnu_insert.is_some_and(|script| {
                            let rank = |s: &OutputSection| {
                                bald_layout_insert_contract::output_position(script, s, outsecs, arch).0
                            };
                            !(rank(prev) < bald_layout_insert_contract::DATA_START_ORDER
                                && rank(&outsecs[i]) >= bald_layout_insert_contract::DATA_START_ORDER)
                        }))
            });
            match segments.last_mut() {
                Some(seg)
                    if (coalesce_text
                        || seg.flags == perm
                        || !lld
                            && scriptless
                            && seg.flags & PF_W != 0
                            && (perm & PF_W != 0 || outsecs[i].is_nobits() && outsecs[i].flags & SHF_TLS == 0)
                        || gnu_insert.is_some() && segment_perm == grouping_perm
                        || !rosegment
                            && (!xosegment || segment_perm != PF_X && grouping_perm != PF_X)
                            && (segment_perm | grouping_perm) & PF_W == 0)
                        && (!placed || lld && scriptless || coalesce_text)
                        && !resumes
                        && !after_bss =>
                {
                    seg.last = pos;
                    seg.flags |= perm;
                    segment_perm = grouping_perm;
                }
                _ => {
                    segments.push(empty_segment(perm, pos));
                    segment_perm = grouping_perm;
                }
            }
        }
    }
    // The first LOAD carries the readable ELF and program headers. Any later
    // executable LOAD can be made execute-only.
    if execute_only {
        let mut demoted = false;
        for (i, seg) in segments.iter_mut().enumerate() {
            if i > 0 && seg.flags == PF_R | PF_X {
                seg.flags = PF_X;
                demoted = true;
            }
        }
        if !demoted {
            diagnostics.warn(format_args!(
                "--execute-only: the only executable segment also carries the ELF headers, \
                 which the loader must read; it stays readable"
            ));
        }
    }
    // The second result controls p_align, independently of LOAD count.
    (segments, magic != bald_args_elf::Magic::Normal)
}
/// Zero output descriptions retain address cursors without owning a mapping.
/// TLS NOBITS contributes to PT_TLS rather than the ordinary memory image.
#[inline]
pub fn mapped_load_count(
    segments: &[Segment],
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    headers_in_first: bool,
) -> usize {
    segments
        .iter()
        .enumerate()
        .filter(|(index, segment)| {
            *index == 0 && headers_in_first
                || order[segment.first..=segment.last].iter().any(|id| {
                    let section = &outsecs[*id];
                    section.size != 0 && !(section.is_nobits() && section.flags & SHF_TLS != 0)
                })
        })
        .count()
}
/// Keep placement's virtual cursors, but omit empty mappings and their file tail.
pub fn omit_empty_loads(
    segments: &mut Vec<Segment>,
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    off: &mut u64,
    headers_size: u64,
) {
    let mut file_end = headers_size;
    segments.retain(|segment| {
        let headers = segment.offset == 0 && segment.filesz >= headers_size;
        let payload = segment.first <= segment.last
            && order[segment.first..=segment.last].iter().any(|id| {
                let section = &outsecs[*id];
                section.size != 0 && !(section.is_nobits() && section.flags & SHF_TLS != 0)
            });
        if !headers && !payload {
            return false;
        }
        if segment.filesz != 0 {
            file_end = file_end.max(segment.offset + segment.filesz);
        }
        true
    });
    *off = (*off).min(file_end);
}

pub fn validate_elf_program_header_count(program_headers: u64) -> Result<()> {
    if program_headers >= u64::from(u16::MAX) {
        return Err(bald_error::unsupported(format!(
            "too many program headers ({program_headers}); extended program-header numbering is not supported"
        )));
    }
    Ok(())
}
fn empty_segment(flags: u32, pos: usize) -> Segment {
    Segment { flags, first: pos, last: pos, vaddr: 0, paddr: 0, offset: 0, filesz: 0, memsz: 0, align: 0 }
}

/// Each output section's index in the section header table: its position in
/// `order` (plus the null header), or — for a section with no header of its
/// own, emptied out or lying inside another — the allocated section around
/// or below its address (else the first above it), as ld moves the symbols
/// of a section it removes: none of them becomes undefined.
/// Past 65279 sections an index no longer fits `st_shndx`: see
/// `bald_layout_placement::symbol_section`.
pub fn header_indices(outsecs: &[OutputSection], order: &[OutputSectionId]) -> Vec<u32> {
    let mut indices = vec![0u32; outsecs.len()];
    if order.is_empty() {
        return indices;
    }
    for (position, &section) in order.iter().enumerate() {
        indices[section.index()] = u32::try_from(position + 1).unwrap_or(u32::MAX);
    }
    // Inspect each output once. Zero/one omission needs no address index;
    // multiple omissions share the existing sorted lookup.
    let mut missing = outsecs.iter().enumerate().filter(|(i, o)| indices[*i] == 0 && o.flags & SHF_ALLOC != 0);
    let Some((first_missing, first)) = missing.next() else {
        return indices;
    };
    let Some((second_missing, _)) = missing.next() else {
        indices[first_missing] = single_header_index(outsecs, order, &indices, first.addr);
        return indices;
    };
    let mut by_addr: Vec<(u64, u64, u32)> = order
        .iter()
        .map(|&s| (&outsecs[s], indices[s.index()]))
        .filter(|(o, _)| o.flags & SHF_ALLOC != 0)
        .map(|(o, index)| (o.addr, o.size, index))
        .collect();
    by_addr.sort_unstable();
    indices[first_missing] = nearby_header_index(&by_addr, first.addr);
    for (i, o) in outsecs.iter().enumerate().skip(second_missing) {
        if indices[i] == 0 && o.flags & SHF_ALLOC != 0 {
            indices[i] = nearby_header_index(&by_addr, o.addr);
        }
    }
    indices
}

fn nearby_header_index(by_addr: &[(u64, u64, u32)], address: u64) -> u32 {
    let below = by_addr.partition_point(|&(addr, _, _)| addr <= address);
    by_addr[..below]
        .iter()
        .rev()
        .find(|&&(addr, size, _)| address < addr + size.max(1))
        .or_else(|| by_addr[..below].last())
        .or_else(|| by_addr.get(below))
        .map_or(0, |&(_, _, index)| index)
}

fn single_header_index(outsecs: &[OutputSection], order: &[OutputSectionId], indices: &[u32], address: u64) -> u32 {
    let (mut below, mut above, mut containing, mut overflowing) = (None, None, None, None);
    for &id in order {
        let s = &outsecs[id];
        if s.flags & SHF_ALLOC == 0 {
            continue;
        }
        let key = (s.addr, s.size, indices[id.index()]);
        if s.addr <= address {
            below = Some(below.map_or(key, |old| key.max(old)));
            match s.addr.checked_add(s.size.max(1)) {
                Some(end) if address < end => containing = Some(containing.map_or(key, |old| key.max(old))),
                None => overflowing = Some(overflowing.map_or(key, |old| key.max(old))),
                _ => {}
            }
        } else {
            above = Some(above.map_or(key, |old| key.min(old)));
        }
    }
    // Only additions preceding the sorted search's first containing key
    // may overflow. Preserve that behavior even with overflow checks enabled.
    if let Some(key) = overflowing
        && containing.is_none_or(|valid| key > valid)
    {
        let _ = key.0 + key.1.max(1);
    }
    containing.or(below).or(above).map_or(0, |(_, _, index)| index)
}

/// Where ld's `_bfd_nearby_section` moves the symbols of the script's
/// description `name` when it was removed (or never made) for holding
/// only assignments: to the allocated section kept before or after it in
/// script order, preferring the one in the segment it would have joined.
/// Having no flags of its own, it matches neither in allocation, so a change
/// of loading or TLS keeps the earlier one; then a writable later one wins
/// over an earlier read-only one, data over code, and else the later one
/// when `addr` reaches it. Unlike ld, a non-allocated neighbour is passed
/// over, so the symbols stay with the image and move with it.
pub fn removed_section_neighbour(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    script: &bald_script_sections::Sections,
    name: &[u8],
    addr: u64,
) -> Option<OutputSectionId> {
    let command = script.commands().iter().position(
        |command| matches!(command, bald_script_sections::Command::Output(os) if os.name.as_bytes() == name),
    )?;
    let after = |s: &OutputSectionId| outsecs[*s].script_index().is_some_and(|index| index > command);
    let alloc = |s: &&OutputSectionId| outsecs[**s].flags & SHF_ALLOC != 0;
    let split = order.iter().position(after).unwrap_or(order.len());
    let prev = order[..split].iter().rev().find(alloc).copied();
    let next = order[split..].iter().find(alloc).copied();
    let (Some(prev), Some(next)) = (prev, next) else {
        return prev.or(next);
    };
    let (p, n) = (&outsecs[prev], &outsecs[next]);
    let differ = |flag: u64| (p.flags ^ n.flags) & flag != 0;
    let earlier = if (p.sh_type == SHT_NOBITS) != (n.sh_type == SHT_NOBITS) || differ(SHF_TLS) {
        true
    } else if differ(SHF_WRITE) {
        n.flags & SHF_WRITE == 0
    } else if differ(SHF_EXECINSTR) {
        n.flags & SHF_EXECINSTR != 0
    } else {
        addr < n.addr
    };
    Some(if earlier { prev } else { next })
}

/// Drop the output sections that came out empty from the section table, as
/// ld does (its `strip_excluded_output_sections`), unless something keeps
/// one: a dot marker or a `KEEP` that matched an input. ld's script keeps the constructor
/// tables, `.init`/`.fini` and `.eh_frame`. They keep their addresses (they
/// take no room); only their headers go. `fed` says which output sections
/// input sections landed in, and is asked only when something is empty;
/// `named` marks those an `--emit-relocs` record names, which stay.
pub fn drop_empty_sections(
    outsecs: &[OutputSection],
    order: &mut Vec<OutputSectionId>,
    script: Option<&bald_script_sections::Sections>,
    named: &[bool],
    keep_inputs: bool,
    provided: impl Fn(&[u8]) -> bool,
    fed: impl FnOnce() -> (Vec<bool>, Vec<bool>),
) {
    if order.iter().all(|s| outsecs[*s].size != 0) {
        return;
    }
    // Which sections inputs feed is a walk over every input section's
    // placement, so compute it only when an empty section's fate depends
    // on it: usually none of them does.
    let fed_cell = std::cell::OnceCell::new();
    let fed_fn = std::cell::Cell::new(Some(fed));
    let fed = || fed_cell.get_or_init(|| fed_fn.take().expect("computed once")());
    let empty_retention = bald_script_empty_policy::Retention::default();
    let replacing = script.filter(|sc| sc.insert().is_none());
    let kept = |s: OutputSectionId| {
        let o = &outsecs[s];
        let inputs = || fed().0.get(s.index()).copied().unwrap_or(false);
        let insert_keep = script
            .filter(|sc| sc.insert().is_some())
            .and_then(|sc| bald_layout_script_types::output_description(sc, o))
            .is_some_and(|d| d.body.iter().any(|c| c.input().is_some_and(|spec| spec.keep)));
        if insert_keep && fed().1.get(s.index()).copied().unwrap_or(false) {
            return true;
        }
        // LLD retains zero-size input sections, including their symbol identity.
        if keep_inputs
            && (o
                .script_index()
                .is_some_and(|command| script.is_some_and(|script| empty_retention.keeps(script, command)))
                || o.inputs.any()
                || o.inputs.boundary()
                || script.is_some_and(|sc| {
                    bald_layout_script_types::output_description(sc, o)
                        .is_some_and(bald_layout_script_types::retains_empty_header)
                }))
        {
            return true;
        }
        match replacing.and_then(|sc| bald_layout_script_types::output_description(sc, o)) {
            Some(description) => description.body.iter().any(|c| match c {
                bald_script_sections::SecCommand::Input(spec) => {
                    spec.keep && fed().1.get(s.index()).copied().unwrap_or(false)
                }
                bald_script_sections::SecCommand::Assign(assignment)
                    if assignment.is_dot_marker()
                        || keep_inputs && (!assignment.provide || provided(assignment.name.as_bytes())) =>
                {
                    true
                }
                bald_script_sections::SecCommand::Assign(_)
                | bald_script_sections::SecCommand::Data(_)
                | bald_script_sections::SecCommand::Fill(_) => false,
            }),
            None if replacing.is_some() => false,
            None => {
                matches!(
                    o.name.as_ref(),
                    b".init_array"
                        | b".fini_array"
                        | b".preinit_array"
                        | b".ctors"
                        | b".dtors"
                        | b".jcr"
                        | b".init"
                        | b".fini"
                        | b".eh_frame"
                ) && inputs()
            }
        }
    };
    order.retain(|&s| outsecs[s].size != 0 || named.get(s.index()).copied().unwrap_or(false) || kept(s));
}

/// Also wraps an empty 32-bit section that landed exactly at the end of the
/// address space (an orphan after a reset vector at 0xfffffff0) to 0, as
/// lld writes it; GNU ld drops it, which `drop_empty_sections` does later.
pub fn validate_section_addresses(
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    check_sections: bool,
    arch: Arch,
    lld: bool,
    script: Option<&bald_script_sections::Sections>,
) -> Result<()> {
    for section in outsecs.iter_mut() {
        let allocated = section.flags & SHF_ALLOC != 0;
        if arch.is_32bit()
            && allocated
            && let Some(script) = script
        {
            section.lma = Lma::new(section.lma.get() & u64::from(u32::MAX));
            if !script.lld {
                section.addr &= u64::from(u32::MAX);
            }
        }
        if arch.is_32bit() && allocated && section.size == 0 {
            if section.addr == 1 << 32 {
                section.addr = 0;
            }
            // Empty orphans can align past the last load byte. They have no
            // physical extent; retain the target-width load-address spelling.
            section.lma = Lma::new(section.lma.get() & u64::from(u32::MAX));
        }
        let end = section.addr.checked_add(section.size);
        anyhow::ensure!(
            !allocated || end.is_some() && section.lma.checked_add(section.size.saturating_sub(1)).is_some(),
            "section {} address range overflows u64",
            String::from_utf8_lossy(&section.name)
        );
        if arch.is_32bit() {
            anyhow::ensure!(
                section.size <= u64::from(u32::MAX)
                    && section.offset <= FileOffset::new(u64::from(u32::MAX))
                    && (!allocated
                        || section.addr <= u64::from(u32::MAX)
                            && section.lma <= Lma::new(u64::from(u32::MAX))
                            && end.is_some_and(|end| end <= 1 << 32)
                            && section.lma + section.size <= Lma::new(1 << 32)),
                "section {} exceeds the ELF32 address space",
                String::from_utf8_lossy(&section.name)
            );
        }
    }
    if !check_sections {
        return Ok(());
    }
    let mut placed: Vec<OutputSectionId> = order
        .iter()
        .copied()
        .filter(|&i| {
            let section = &outsecs[i];
            section.flags & SHF_ALLOC != 0
                && section.size != 0
                // A TLS NOBITS section is a thread-block image, not a range
                // of the address space, so it overlaps by design.
                && !(section.flags & SHF_TLS != 0 && section.is_nobits())
        })
        .collect();
    // Loaded bytes may not share a load address, overlays or not: ld checks
    // that first, and names the later section first.
    let mut loaded: Vec<&OutputSection> =
        placed.iter().map(|&i| &outsecs[i]).filter(|section| !section.is_nobits()).collect();
    bald_layout_file_overlap::check(&mut loaded)?;
    loaded.sort_by_key(|section| section.lma);
    for pair in loaded.windows(2) {
        let (p, s) = (pair[0], pair[1]);
        let p_end = p.lma.wrapping_add(p.size - 1);
        if s.lma <= p_end || p_end < p.lma {
            return Err(bald_error::invalid_invocation(format!(
                "section {} LMA [{:016x},{:016x}] overlaps section {} LMA [{:016x},{:016x}]",
                String::from_utf8_lossy(&s.name),
                s.lma,
                s.lma.wrapping_add(s.size - 1),
                String::from_utf8_lossy(&p.name),
                p.lma,
                p_end,
            )));
        }
    }
    if lld {
        placed.retain(|&id| outsecs[id].flags & SHF_TLS == 0);
    }
    placed.sort_by_key(|section| outsecs[*section].addr);
    // Two sections starting at one address are overlays, hand-written or
    // not, and ld then checks no addresses at all.
    let addr = |section: &OutputSectionId| outsecs[*section].addr;
    if !lld && placed.windows(2).any(|pair| addr(&pair[0]) == addr(&pair[1])) {
        return Ok(());
    }
    let overlay_of = |section: OutputSectionId| -> Option<u32> {
        script.and_then(|sc| sc.output(&outsecs[section].name)).and_then(|os| os.overlay)
    };
    for pair in placed.windows(2) {
        let (a, b) = (&outsecs[pair[0].index()], &outsecs[pair[1].index()]);
        if overlay_of(pair[0]).is_some() && overlay_of(pair[0]) == overlay_of(pair[1]) {
            continue;
        }
        if a.addr + a.size > b.addr {
            return Err(bald_error::invalid_invocation(format!(
                "section {} VMA [{:016x},{:016x}] overlaps section {} VMA [{:016x},{:016x}]",
                String::from_utf8_lossy(&a.name),
                a.addr,
                a.addr + a.size - 1,
                String::from_utf8_lossy(&b.name),
                b.addr,
                b.addr + b.size - 1,
            )));
        }
    }
    Ok(())
}

/// The thread-local sections must be one run in the image — the PT_TLS
/// template — with nothing else between them, or ld's "TLS sections are not
/// adjacent". Only a script can arrange otherwise.
pub fn validate_tls_adjacent(outsecs: &[OutputSection], order: &[OutputSectionId]) -> Result<()> {
    validate_tls_adjacent_in(outsecs, order, false, None)
}

/// Script order owns TBSS overlap; the default GNU map also checks moved sections.
pub fn validate_tls_adjacent_in(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    script_order: bool,
    script: Option<&bald_script_sections::Sections>,
) -> Result<()> {
    let placed = order.iter().map(|section| &outsecs[*section]).enumerate().filter(|(_, s)| {
        s.flags & SHF_ALLOC != 0
            && (s.size != 0 || s.flags & SHF_TLS != 0 && s.inputs.any())
            && !bald_layout_insert_contract::empty_label(script, s)
    });
    let is_tls = |(_, s): &(usize, &OutputSection)| s.flags & SHF_TLS != 0;
    let mut tail = placed.clone().skip_while(|s| !is_tls(s));
    let Some(mut previous) = tail.next() else {
        return Ok(());
    };
    let run = tail.clone().take_while(is_tls);
    let mut after = tail.skip_while(is_tls);
    if let Some(intruder) = after.next()
        && after.any(|s| is_tls(&s))
    {
        return Err(bald_error::invalid_invocation(format!(
            "TLS sections are not adjacent: non-TLS section {} lies between them",
            String::from_utf8_lossy(&intruder.1.name)
        )));
    }
    // Nor between them in memory: a `--section-start=.tbss=` placed apart
    // would stretch the PT_TLS template over everything in between, which
    // GNU ld refuses the same way. Only these unusual gaps need a list of
    // non-TLS sections for repeated memory-overlap searches.
    let mut memory_sections = None;
    for next in run {
        let end = previous.1.addr + previous.1.size;
        if next.1.addr > end.next_multiple_of(next.1.align.max(1))
            && let Some(intruder) = tls_gap_intruder(
                placed.clone(),
                &mut memory_sections,
                end..next.1.addr.saturating_add(u64::from(!script_order)),
                if script_order { next.0 } else { usize::MAX },
            )
        {
            return Err(bald_error::invalid_invocation(format!(
                "TLS sections are not adjacent: non-TLS section {} lies between {} and {} \
                     in memory",
                String::from_utf8_lossy(&intruder.name),
                String::from_utf8_lossy(&previous.1.name),
                String::from_utf8_lossy(&next.1.name)
            )));
        }
        previous = next;
    }
    Ok(())
}

// `placed` already excludes empty non-TLS sections. Fuse the first search
// with building the list: an early error need not materialize the whole image.
fn tls_gap_intruder<'a>(
    placed: impl Iterator<Item = (usize, &'a OutputSection)>,
    cached: &mut Option<Vec<(usize, &'a OutputSection)>>,
    gap: std::ops::Range<u64>,
    before: usize,
) -> Option<&'a OutputSection> {
    if let Some(sections) = cached {
        return sections.iter().find(|(at, s)| *at < before && gap.contains(&s.addr)).map(|(_, s)| *s);
    }
    let mut sections = Vec::new();
    for (at, section) in placed.filter(|(_, s)| s.flags & SHF_TLS == 0) {
        if at < before && gap.contains(&section.addr) {
            return Some(section);
        }
        sections.push((at, section));
    }
    *cached = Some(sections);
    None
}

pub fn tls_layout(outsecs: &[OutputSection], arch: Arch, page: u64) -> (Option<TlsInfo>, u64) {
    tls_layout_in(outsecs, arch, page, false)
}

/// Personality-specific TP placement, including an unaligned PT_TLS start.
pub fn tls_layout_in(outsecs: &[OutputSection], arch: Arch, _page: u64, lld: bool) -> (Option<TlsInfo>, u64) {
    let mut sections = outsecs
        .iter()
        .filter(|section| section.flags & SHF_TLS != 0 && (section.size != 0 || lld && section.inputs.any()));
    let Some(first) = sections.next() else {
        return (None, 0);
    };
    let mut tls = TlsInfo {
        vaddr: first.addr,
        paddr: first.lma.get(),
        offset: first.offset.get(),
        filesz: 0,
        memsz: 0,
        align: 1,
    };
    let mut filesz_end = 0;
    let mut memsz_end = 0;
    for section in std::iter::once(first).chain(sections) {
        if section.addr < tls.vaddr {
            tls.vaddr = section.addr;
            tls.paddr = section.lma.get();
            tls.offset = section.offset.get();
        }
        tls.align = tls.align.max(section.align);
        memsz_end = memsz_end.max(section.addr + section.size);
        if !section.is_nobits() {
            filesz_end = filesz_end.max(section.addr + section.size);
        }
    }
    tls.filesz = filesz_end.saturating_sub(tls.vaddr);
    tls.memsz = memsz_end - tls.vaddr;
    // A non-alloc SHF_TLS section puts PT_TLS at 0; TP then wraps below it
    // as GNU ld and lld compute it.
    let variant_one = |tcb: u64| {
        if lld {
            let base = tls.vaddr.wrapping_sub(tcb);
            base.wrapping_sub(base & (tls.align - 1))
        } else {
            tls.vaddr.wrapping_sub(align_up(tcb, tls.align))
        }
    };
    let block = if lld { tls.vaddr & !(tls.align - 1) } else { tls.vaddr };
    let tp_addr = match arch {
        Arch::Aarch64 | Arch::Aarch64Be => variant_one(TCB_SIZE_AARCH64),
        // Variant 1 as on aarch64, with the ARM EABI's two-word TCB.
        Arch::Arm | Arch::ArmBe => variant_one(8),
        // Variant 2: TP (%g7 on SPARC) is the end of the block, on s390x
        // and SPARC as on x86.
        Arch::X86_64 | Arch::X86 | Arch::S390x | Arch::Sparc64 => align_up(tls.vaddr + tls.memsz, tls.align),
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be | Arch::LoongArch64 | Arch::LoongArch32 => {
            block
        }
        // Variant 1 with a two-word TCB at TP, as mold's get_tp_addr.
        Arch::Sh4 | Arch::Sh4Be => variant_one(8),
        // Variant 1 with PowerPC's bias: the thread pointer (r13, r2 on
        // ppc32) sits 0x7000 past the block.
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 | Arch::Ppc32 => block.wrapping_add(bald_elf_ppc64::TP_OFFSET),
        // m68k too (glibc's TLS_TCB_OFFSET), as mold's get_tp_addr.
        Arch::M68k => block.wrapping_add(bald_elf_m68k::TP_OFFSET),
    };
    (Some(tls), tp_addr)
}

/// Whether the image has a PT_PHDR (given a LOAD maps the headers). GNU ld
/// writes one only beside PT_INTERP (`_bfd_elf_map_sections_to_segments`):
/// a shared library or a static PIE has none. lld writes one for every
/// image whose headers it loads, a static executable's too, and `-N`/`-n`
/// load none. Nothing needs it there: glibc takes a library's or a static
/// PIE's load bias from its mapping or `_DYNAMIC`, and the kernel finds
/// AT_PHDR from `e_phoff` in the LOAD that maps it.
/// A nonempty TLS input (GNU: not a `.tdata : { QUAD(7) }` TLS by name only)
/// or, in LLD, description reserves the TLS program header.
pub fn has_tls_sections_in(outsecs: &[OutputSection], lld: bool) -> bool {
    let tls = |s: &OutputSection| s.size != 0 && (s.inputs.any() || s.is_nobits() || lld) || lld && s.inputs.any();
    outsecs.iter().any(|section| section.flags & SHF_TLS != 0 && tls(section))
}
/// GNU emits its property header only for a mapped section of the ABI name.
pub fn has_property_header(outsecs: &[OutputSection], order: &[OutputSectionId], present: bool) -> bool {
    present
        && order
            .iter()
            .any(|&id| outsecs[id].name.as_ref() == b".note.gnu.property" && outsecs[id].flags & SHF_ALLOC != 0)
}

pub fn has_phdr_header(interp: bool, lld: bool, magic: bald_args_elf::Magic, headerless: bool) -> bool {
    if lld && (headerless || magic == bald_args_elf::Magic::NMagic) {
        return false;
    }
    interp || (lld && magic == bald_args_elf::Magic::Normal && !headerless)
}

/// Runs of allocated notes that share one PT_NOTE, as index ranges into the
/// section order.
///
/// A note nobody can find is not a note: `.note.package` is read by a crash
/// handler walking the program headers of a core dump, the ABI tag by the
/// loader, and a stripped image has no section headers to look through at
/// all. ld covers them with PT_NOTE segments and so does bald. Notes that
/// disagree on alignment go in separate segments — a consumer walks a
/// segment at its `p_align`, so a run at 8 cannot be read as one at 4 —
/// which is why a glibc link comes out with two of them.
/// Retain each run's alignment before script replay adjusts section headers.
pub fn note_groups(outsecs: &[OutputSection], order: &[OutputSectionId]) -> Vec<(usize, usize, u64)> {
    note_groups_for(outsecs, order, None, &[])
}

pub fn note_groups_for(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    script: Option<&bald_script_sections::Sections>,
    section_start: &[(String, u64)],
) -> Vec<(usize, usize, u64)> {
    let mut groups: Vec<(usize, usize, u64)> = Vec::new();
    for (pos, &i) in order.iter().enumerate() {
        let osec = &outsecs[i];
        if osec.sh_type != SHT_NOTE || osec.flags & SHF_ALLOC == 0 || osec.size == 0 {
            continue;
        }
        match groups.last_mut() {
            // Adjacent in the order and equally aligned: one segment. The
            // gap between them is the alignment padding, which the note
            // walker skips the same way it skips a note's own padding.
            // Before built-in address assignment, permissions and explicit
            // placements identify boundaries that can introduce LOAD gaps.
            Some(last)
                if last.1 + 1 == pos
                    && outsecs[order[last.1].index()].align == osec.align
                    && !section_start.iter().any(|(name, _)| {
                        name.as_bytes() == osec.name.as_ref() || name.as_bytes() == outsecs[order[last.1]].name.as_ref()
                    })
                    && (script.is_some()
                        || (outsecs[order[last.1]].flags ^ osec.flags) & (SHF_WRITE | SHF_EXECINSTR) == 0)
                    && script.is_none_or(|sc| script_note_contiguous(&outsecs[order[last.1]], osec, sc)) =>
            {
                last.1 = pos
            }
            _ => groups.push((pos, pos, osec.align)),
        }
    }
    groups
}

/// Header groups are planned before address replay. GNU descriptions without
/// an intervening dot/region transition inherit the preceding note's mapping;
/// explicit constant addresses can prove contiguity before replay as well.
fn script_note_contiguous(
    previous: &OutputSection,
    current: &OutputSection,
    script: &bald_script_sections::Sections,
) -> bool {
    use bald_script_expr::Expr;
    let desc = |section| bald_layout_script_types::output_description(script, section);
    if desc(current).is_none()
        && script.regions().is_empty()
        && let Some(output) = desc(previous)
        && !output.noload
        && output.region.is_none()
        && output.lma_region.is_none()
        && let Some(command) = previous.script_index()
    {
        return !script.commands()[command + 1..]
            .iter()
            .take_while(|command| !matches!(command, bald_script_sections::Command::Output(_)))
            .any(|command| matches!(command, bald_script_sections::Command::Assign(assign) if assign.is_dot()));
    }
    if desc(previous).is_none() && desc(current).is_none() {
        return previous.script_index() == current.script_index();
    }
    let Some((a, b)) = desc(previous).zip(desc(current)) else {
        return false;
    };
    if a.region != b.region || a.lma_region != b.lma_region || a.noload || b.noload {
        return false;
    }
    let Some((first, last)) = previous.script_index().zip(current.script_index()) else {
        return false;
    };
    if first >= last
        || script.commands()[first + 1..last].iter().any(|command| {
            matches!(command, bald_script_sections::Command::Assign(assign) if assign.is_dot())
                || matches!(command, bald_script_sections::Command::Output(_))
        })
    {
        return false;
    }
    let follows = |address: u64, next: u64| {
        address
            .checked_add(previous.size)
            .and_then(|end| end.checked_add(current.align.max(1) - 1))
            .is_some_and(|end| end & !(current.align.max(1) - 1) == next)
    };
    let vma = match (&a.addr, &b.addr) {
        (_, None) => true,
        (Some(Expr::Num(first)), Some(Expr::Num(next))) => follows(*first, *next),
        _ => false,
    };
    if !vma {
        return false;
    }
    match (&a.at, &b.at) {
        (_, None) => true,
        (Some(Expr::Num(first)), Some(Expr::Num(next))) => follows(*first, *next),
        _ => false,
    }
}

/// LLD spans file bytes preceding the template's last member, excluding
/// virtual LOAD gaps and later sections that reuse TBSS's addresses.
pub fn tls_file_size(
    outsecs: &[OutputSection],
    order: &[OutputSectionId],
    last: OutputSectionId,
    start: u64,
    end: u64,
    file_start: u64,
) -> u64 {
    let Some(last) = order.iter().position(|&section| section == last) else {
        return 0;
    };
    order[..=last]
        .iter()
        .map(|&section| &outsecs[section])
        .filter(|section| {
            !section.is_nobits() && section.flags & SHF_ALLOC != 0 && section.addr >= start && section.addr < end
        })
        .map(|section| section.offset.get() + section.size.min(end - section.addr))
        .max()
        .unwrap_or(file_start)
        .saturating_sub(file_start)
}

pub fn execute_only(segments: &mut [Segment], headers_size: u64) {
    for segment in segments {
        if segment.flags == PF_R | PF_X && !(segment.offset == 0 && segment.filesz >= headers_size) {
            segment.flags = PF_X;
        }
    }
}

#[cfg(test)]
mod tests {
    use bald_address_domains::FileOffset;
    use bald_address_domains::Lma;
    #[test]
    fn final_elf_program_header_count_stops_before_pn_xnum() {
        use super::validate_elf_program_header_count as validate;
        assert!(validate(u64::from(u16::MAX) - 1).is_ok());
        assert!(validate(u64::from(u16::MAX)).is_err());
    }

    #[test]
    fn tls_sections_placed_apart_in_memory_are_not_adjacent() {
        use bald_elf_types::{SHF_ALLOC, SHF_TLS, SHF_WRITE, SHT_NOBITS, SHT_PROGBITS};
        use bald_layout_merge_types::{OutputSection, OutputSectionId};
        let section = |name: &[u8], tls: bool, sh_type: u32, addr: u64| OutputSection {
            mbind_node: 0,
            name: name.into(),
            flags: SHF_ALLOC | SHF_WRITE | if tls { SHF_TLS } else { 0 },
            sh_type,
            script_command: None,
            align: 4,
            size: 8,
            entsize: 0,
            addr,
            lma: Lma::at_vma(addr),
            offset: FileOffset::new(0),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::ORDINARY,
            script_name_primary: false,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        };
        let order: Vec<_> = (0..3).map(OutputSectionId::from_u32).collect();
        let mut outsecs = vec![
            section(b".tdata", true, SHT_PROGBITS, 0x403000),
            section(b".tbss", true, SHT_NOBITS, 0x403008),
            section(b".init_array", false, SHT_PROGBITS, 0x403008),
        ];
        assert!(super::validate_tls_adjacent(&outsecs, &order).is_ok());
        // An aligned `.tbss` takes no room: `.init_array` starts below it.
        for align in [64, 512, 4096, 8192] {
            outsecs[1].align = align;
            outsecs[1].addr = 0x403008u64.next_multiple_of(align);
            assert!(super::validate_tls_adjacent(&outsecs, &order).is_ok());
        }
        // `--section-start=.tbss=0x600000`.
        outsecs[1].addr = 0x600000;
        let err = super::validate_tls_adjacent(&outsecs, &order).unwrap_err();
        assert!(err.to_string().contains(".init_array"), "{err}");
    }

    #[test]
    fn non_alloc_tls_at_zero_wraps_the_thread_pointer() {
        use bald_elf_types::{Arch, SHF_TLS, SHT_PROGBITS};
        use bald_layout_merge_types::OutputSection;
        // `.section .tdbg,"T"`: GNU ld and lld put PT_TLS at 0.
        let outsecs = [OutputSection {
            mbind_node: 0,
            name: b".tdbg".as_slice().into(),
            flags: SHF_TLS,
            sh_type: SHT_PROGBITS,
            script_command: None,
            align: 1,
            size: 4,
            entsize: 0,
            addr: 0,
            lma: Lma::new(0),
            offset: FileOffset::new(0xec),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::ORDINARY,
            script_name_primary: false,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        }];
        for (arch, tcb) in [(Arch::Aarch64, 16), (Arch::Arm, 8), (Arch::Sh4, 8)] {
            let (tls, tp) = super::tls_layout(&outsecs, arch, 0x1000);
            assert_eq!((tls.unwrap().vaddr, tp), (0, 0u64.wrapping_sub(tcb)));
        }
    }

    #[test]
    fn empty_elf32_sections_at_the_end_of_the_address_space_wrap() {
        use bald_elf_types::{Arch, SHF_ALLOC, SHF_EXECINSTR, SHT_PROGBITS};
        use bald_layout_merge_types::{OutputSection, OutputSectionId};
        let section = |name: &[u8], addr: u64, size: u64| OutputSection {
            mbind_node: 0,
            name: name.into(),
            flags: SHF_ALLOC | SHF_EXECINSTR,
            sh_type: SHT_PROGBITS,
            script_command: None,
            align: 4,
            size,
            entsize: 0,
            addr,
            lma: Lma::at_vma(addr),
            offset: FileOffset::new(0),
            rank: 0,
            inputs: bald_output_section_bits::HostedInputs::ORDINARY,
            script_name_primary: false,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        };
        let order: Vec<_> = (0..2).map(OutputSectionId::from_u32).collect();
        let mut outsecs = vec![section(b".reset", 0xffff_fff0, 0x10), section(b".text", 1 << 32, 0)];
        super::validate_section_addresses(&mut outsecs, &order, true, Arch::X86, false, None).unwrap();
        assert_eq!((outsecs[1].addr, outsecs[1].lma.get()), (0, 0));
        // A section with contents past the end still does not fit.
        let mut outsecs = vec![section(b".reset", 0xffff_fff0, 0x11)];
        let order = [OutputSectionId::from_u32(0)];
        assert!(super::validate_section_addresses(&mut outsecs, &order, true, Arch::X86, false, None).is_err());
    }
}
