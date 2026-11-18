//! The LOAD segments of a script-laid-out image, mapped from the sections
//! the way GNU ld maps them (BFD's `_bfd_elf_map_sections_to_segments`):
//! the allocated sections in load-address order, a new segment where the
//! address-to-load-address difference changes, where the next section would
//! overlap or skip a whole page, where loaded bytes follow a NOBITS section,
//! where the `MEMORY` region changes, and — off a shared page — where code
//! meets non-code under `-z separate-code` or a writable section follows
//! read-only ones. Run as ld.lld, a segment also ends — off a shared page —
//! where the permissions change, as lld's `createPhdrs` ends one, and where
//! the RELRO sections end ([`relro`]). Under
//! `-N`/`-n` (not demand paged) neither code nor writability ends one, nor
//! (run as ld.lld) a skipped page, nor permissions under `-N`, where lld
//! makes every section RWX.

pub mod lld;
mod relro;

use anyhow::Result;
use bald_address_domains::{FileOffset, Lma};
use bald_elf_types::{PF_R, PF_W, PF_X, SHF_ALLOC, SHF_EXECINSTR, SHF_TLS, SHF_WRITE};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Paging, Segment, SegmentRules};
use bald_layout_script_groups::{backwards_pages, original_lmas};
use bald_layout_script_output::congruent;
use bald_layout_script_phdr::load_groups_at;
use bald_script_sections::Sections;

/// How a script's image maps to segments: the page size, and where
/// segments end ([`SegmentRules`]).
#[derive(Clone, Copy)]
pub struct SegmentPolicy<'a> {
    pub anchors: &'a [i64],
    /// LOAD slots already reserved and target PHDR width for removed LLD headers.
    pub header_reserve: (u64, u64),
    pub physical: &'a [Option<u64>],
    pub headerless: bool,
    pub page: u64,
    pub rules: SegmentRules,
    /// The headers must be loaded (the image has a PT_PHDR).
    pub load_headers: bool,
    /// The script, whose `PHDRS` LOADs, when it declares them, are the
    /// segments: their sections go in the file by load address, as ld
    /// lays out a segment (offset = p_offset + lma - p_paddr).
    pub script: &'a Sections,
    /// The `MEMORY` regions: ld starts a new segment where the region changes.
    pub regions: &'a [bald_script_symbol_types::snapshots::Region],
    pub assigned_regions: &'a [Option<usize>],
    /// Where `DATA_SEGMENT_RELRO_END` took `.` (from, to): run as ld.lld,
    /// its `.relro_padding` fills that, a RELRO section of its own.
    pub relro_padding: Option<(u64, u64)>,
    /// GNU ld: the empty output sections its section table keeps, by
    /// section index. ld maps them to segments like any other, so one can
    /// make a LOAD of its own (and count in `SIZEOF_HEADERS`).
    pub kept_empty: Option<&'a [bool]>,
}

fn is_tbss(o: &OutputSection) -> bool {
    o.flags & SHF_TLS != 0 && o.is_nobits()
}

/// The segments of a script's image: the LOADs, the file offset past the
/// loaded image, the address past it, and — run as ld.lld with its RELRO
/// rule ([`bald_layout_placement::LldSegments::relro`]) — the PT_GNU_RELRO
/// region.
pub struct Laid {
    pub address_diagnostics: Vec<(bool, String)>,
    pub segments: Vec<Segment>,
    pub file_end: u64,
    pub image_end: u64,
    pub relro: Option<bald_layout_script_state::RelroBounds>,
}

/// Simple INSERT fragments retain built-in geometry; collect all their final RELRO runs too.
pub fn insert_relro(
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    script: &Sections,
    now: bool,
    page: u64,
) -> Option<bald_layout_script_state::RelroBounds> {
    let mut run = relro::Run::default();
    let got = relro::got_host(outputs, script);
    let commands = script.relro_commands();
    for &id in order {
        let section = &outputs[id];
        if section.flags & SHF_ALLOC != 0 && section.size != 0 {
            run.step(
                section,
                now,
                got == Some(id.index()) || section.script_index().is_some_and(|command| commands.contains(&command)),
                Some(page),
            );
        }
    }
    run.bounds()
}

/// Lay out the LOAD segments, giving every allocated section its file
/// offset.
pub fn layout(
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    headers_size: u64,
    base: u64,
    policy: SegmentPolicy<'_>,
) -> Result<Laid> {
    layout_retained(outsecs, order, headers_size, base, policy, &Default::default())
}

fn layout_retained(
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    headers_size: u64,
    base: u64,
    policy: SegmentPolicy<'_>,
    retention: &bald_script_empty_policy::Retention,
) -> Result<Laid> {
    let page = policy.page;
    if !page.is_power_of_two() {
        return Err(bald_error::internal(format!(
            "internal error: script segment page size {page} is not a power of two"
        )));
    }
    if let Some(missing) = order.iter().find(|o| o.index() >= outsecs.len()) {
        return Err(bald_error::internal(format!(
            "internal error: script segment order names missing output section {}",
            missing.index()
        )));
    }
    // (position in `order`, section index), for the allocated sections with
    // bytes, sorted as ld sorts them: by load address, then address, NOBITS
    // after loaded sections at one address, smaller first.
    let mut sections: Vec<(usize, usize)> = order
        .iter()
        .enumerate()
        .map(|(position, o)| (position, o.index()))
        .filter(|&(_, s)| {
            outsecs[s].flags & SHF_ALLOC != 0
                && (outsecs[s].size != 0
                    || if policy.script.lld {
                        !lld::absent(&outsecs[s], policy.script, retention)
                    } else {
                        policy.kept_empty.is_some_and(|kept| kept.get(s).copied().unwrap_or(false))
                    })
        })
        .collect();
    let to_end = |o: &OutputSection| o.is_nobits() && o.flags & SHF_TLS == 0;
    let load_size = |o: &OutputSection| if o.is_nobits() { 0 } else { o.size };
    if !policy.script.lld {
        sections.sort_by(|&(pa, a), &(pb, b)| {
            let (a, b) = (&outsecs[a], &outsecs[b]);
            (a.lma, a.addr, to_end(a), load_size(a), pa).cmp(&(b.lma, b.addr, to_end(b), load_size(b), pb))
        });
    }

    // Group them into segments.
    let mut groups: Vec<Vec<(usize, usize)>> = Vec::new();
    let mut backwards = false;
    let (mut writable, mut executable, mut lead_perm) = (false, false, 0);
    let mut last: Option<(u64, u64, u64, bool)> = None; // (lma, vma, size, loaded)
    let lld_relro = policy.rules.lld.and_then(|lld| lld.relro);
    let mut relro = relro::Run::default();
    let got_host = lld_relro.and_then(|_| relro::got_host(outsecs, policy.script));
    let script_relro = policy.script.relro_commands();
    let mut padding = policy.relro_padding.filter(|&(from, to)| from < to);
    let mut last_region = None;
    let mut last_lma_region = None;
    let region_of =
        |address: u64| (policy.regions.iter()).position(|r| address >= r.origin && address - r.origin < r.length);
    for &(position, s) in &sections {
        let o = &outsecs[s];
        // TLS NOBITS occupies the thread block, not the process image. It
        // neither starts a LOAD nor changes the previous file-backed end.
        if is_tbss(o) {
            if policy.rules.lld.is_none()
                && last.is_some_and(|(lma, vma, size, _)| {
                    lma.wrapping_sub(vma) == o.lma.get().wrapping_sub(o.addr)
                        && vma.wrapping_add(size).saturating_sub(1) / page == o.addr / page
                })
                && let Some(group) = groups.last_mut()
            {
                group.push((position, s));
                writable |= o.flags & SHF_WRITE != 0;
                executable |= o.flags & SHF_EXECINSTR != 0;
            }
            continue;
        }
        let region = if policy.rules.lld.is_none() {
            policy.assigned_regions.get(s).copied().flatten()
        } else {
            region_of(o.addr)
        };
        let lma_region = o
            .script_index()
            .filter(|_| policy.script.lld)
            .and_then(|index| policy.script.commands()[index].output())
            .and_then(|description| description.lma_region.as_deref())
            .map(|name| policy.script.region_of(name));
        let lma_boundary = policy.script.lld && last.is_some() && last_lma_region != lma_region;
        last_lma_region = lma_region;
        let loaded = !o.is_nobits() || o.flags & SHF_TLS != 0;
        if let Some((from, to)) = padding.filter(|&(from, _)| o.addr >= from) {
            relro.pad(from, to);
            padding = None;
        }
        let relro_end = match lld_relro {
            Some(now) => relro.step(
                o,
                now,
                got_host == Some(s) || o.script_index().is_some_and(|i| script_relro.contains(&i)),
                Some(page),
            ),
            None => false,
        };
        let new_segment = match last {
            None => true,
            Some((last_lma, last_vma, last_size, last_loaded)) => {
                let end = last_lma.wrapping_add(last_size);
                let next_page = (end.wrapping_add(page - 1) & !(page - 1)).wrapping_add(page);
                if lma_boundary
                    || last_lma.wrapping_sub(last_vma) != o.lma.get().wrapping_sub(o.addr)
                    || o.lma.get() < end
                    || end < last_lma
                    || !policy.regions.is_empty() && last_region != region
                {
                    true
                } else {
                    let rules = policy.rules;
                    let paged = rules.paging == Paging::Demand;
                    let shared = (end.wrapping_sub(1) & !(page - 1)) == (o.lma.get() & !(page - 1));
                    if paged && shared {
                        // LLD retains permission boundaries even on one page;
                        // firmware loaders consume these regions directly.
                        // GNU coalesces the shared page into one LOAD.
                        relro_end || rules.lld.is_some_and(|l| l.breaks(lead_perm, o.perm_for(true)))
                    } else {
                        // A whole page skipped (not by lld, whose LOAD
                        // spans the gap), or loaded bytes after NOBITS ones;
                        // demand paged, code meeting non-code (GNU ld's
                        // -z separate-code) or writable after read-only; and
                        // (lld, off a shared page, not under -N) a change of
                        // permissions; and (lld) the RELRO run's end.
                        let skips = ((next_page > last_lma && next_page <= o.lma.get()) && rules.lld.is_none())
                            || (!last_loaded && loaded && rules.lld.is_none());
                        let page_rules = paged
                            && ((rules.separate_code
                                && rules.lld.is_none()
                                && executable != (o.flags & SHF_EXECINSTR != 0))
                                || (!writable && o.flags & SHF_WRITE != 0));
                        let lld = (!paged || !shared)
                            && rules.paging != Paging::OMagic
                            && (rules.lld).is_some_and(|lld| lld.breaks(lead_perm, o.perm_for(true)));
                        relro_end || skips || page_rules || lld
                            || rules.lld.is_some()
                                && o.script_index().and_then(|i| policy.script.commands().get(i))
                                    .is_some_and(|c| matches!(c, bald_script_sections::Command::Output(output) if output.at.is_some()))
                    }
                }
            }
        };
        if new_segment {
            backwards |= last.is_some_and(|(_, address, _, _)| o.addr < address);
            groups.push(Vec::new());
            writable = false;
            executable = false;
            lead_perm = o.perm_for(policy.rules.lld.is_some());
        }
        writable |= o.flags & SHF_WRITE != 0;
        executable |= o.flags & SHF_EXECINSTR != 0;
        let size = if is_tbss(o) { 0 } else { o.size };
        last = Some((o.lma.get(), o.addr, size, loaded));
        last_region = region;
        if let Some(group) = groups.last_mut() {
            group.push((position, s));
        }
    }
    if let Some((from, to)) = padding {
        relro.pad(from, to);
    }
    // LLD removes a LOAD only after every kept section has joined it.
    // GNU ld keeps a LOAD that holds only kept empty sections.
    groups.retain(|group| {
        !policy.script.lld && policy.kept_empty.is_some() || group.iter().any(|&(_, s)| outsecs[s].size != 0)
    });
    let declared = !policy.script.phdrs().is_empty();
    let mut group_physical = Vec::new();
    if declared {
        groups = load_groups_at(policy.script, outsecs, order, policy.anchors, policy.physical)?
            .into_iter()
            .map(|(index, group)| {
                if !policy.physical.is_empty() {
                    group_physical.push(policy.physical.get(index).copied().flatten());
                }
                group
            })
            .collect();
    }
    // No segment for a lone `.tbss` at the end.
    if !declared && groups.last().is_some_and(|g| g.len() == 1 && is_tbss(&outsecs[g[0].1])) {
        groups.pop();
    }

    let mut address_diagnostics = Vec::new();
    if declared && !policy.script.lld {
        for group in &groups {
            original_lmas(group, outsecs, &mut address_diagnostics);
        }
    }
    let mut segments: Vec<Segment> = Vec::new();
    let mut offset = headers_size;
    let gnu_omagic = policy.rules.paging == Paging::OMagic && policy.rules.lld.is_none();
    // From the lowest section, not the default base: a script's image may
    // lie wholly below it (`. = 0x10000;`).
    let mut image_end = (sections.iter()).map(|&(_, s)| outsecs[s].addr).min().unwrap_or(base);
    // The headers go in the first segment when the script left room for
    // them below its first section on that page — or, when they must be
    // loaded, on the pages below it, so long as that does not wrap below
    // address 0; under -z separate-code, with code first, they get a
    // segment of their own instead, a page lower when they would otherwise
    // share the code's page — ld's layout.
    let first =
        if declared { groups.first().map(|g| &outsecs[g[0].1]) } else { sections.first().map(|&(_, s)| &outsecs[s]) };
    // LLD tests the lowest allocated VMA, including outputs appearing later
    // in script order, and places headers immediately below that address.
    let header_address = if policy.rules.lld.is_some() {
        order
            .iter()
            .map(|id| &outsecs[id.index()])
            .filter(|o| o.flags & SHF_ALLOC != 0 && !lld::absent(o, policy.script, retention))
            .map(|o| o.addr)
            .min()
            .unwrap_or(base)
    } else {
        first.map_or(base, |o| o.lma.get())
    };
    // INSERT augments the built-in image: unlike a full LLD script it
    // cannot discard the headers when its first section starts on a page.
    let mut headers_in_first = !policy.headerless
        && policy.rules.paging == Paging::Demand
        && first.is_some_and(|o| {
            header_address & (page - 1) >= headers_size
                || ((policy.rules.lld.is_none() || policy.script.insert().is_some())
                    && policy.load_headers
                    && header_address >= headers_size
                    && o.lma.get() >= headers_size
                    && o.addr >= headers_size)
        });
    if backwards
        && policy.script.lld
        && !declared
        && policy.rules.paging == Paging::Demand
        && !backwards_pages(&mut groups, outsecs, page)
        && !headers_in_first
    {
        // Sparse backwards LOADs that share no page keep LLD's file order.
        groups.sort_by_key(|group| group[0].0);
    }
    // lld keeps the headers off code with its read-only segment.
    let headers_off_code = match policy.rules.lld {
        Some(lld) => lld.rosegment,
        None => policy.rules.separate_code,
    };
    if !declared
        && !policy.headerless
        && headers_off_code
        && policy.rules.lld.is_some()
        && policy.rules.paging == Paging::Demand
        && let Some(first) = first.filter(|o| o.flags & SHF_EXECINSTR != 0)
        && let Some(lowest) = sections
            .iter()
            .map(|&(_, i)| &outsecs[i])
            .min_by_key(|o| o.addr)
            .filter(|o| o.addr < first.addr && o.addr % page >= headers_size)
    {
        let address = lowest.addr & !(page - 1);
        segments.push(Segment {
            flags: PF_R,
            first: 0,
            last: 0,
            vaddr: address,
            paddr: address,
            offset: 0,
            filesz: headers_size,
            memsz: headers_size,
            align: 0,
        });
        headers_in_first = false;
    }
    // LLD's PF_R header LOAD ends where a first section breaks from it (RW, --rosegment code).
    let (lld, code) = (policy.rules.lld, |o: &OutputSection| headers_off_code && o.flags & SHF_EXECINSTR != 0);
    let breaks = |o: &&OutputSection| lld.map_or(code(o), |lld| lld.breaks(PF_R, o.perm_for(true)));
    if headers_in_first && let Some(o) = first.filter(breaks) {
        let mut header_lma = header_address.wrapping_sub(headers_size) & !(page - 1);
        let shares_page = (header_lma + headers_size - 1) & !(page - 1) == o.lma.get() & !(page - 1);
        if policy.rules.lld.is_some() || !shares_page || header_lma >= page {
            if shares_page && policy.rules.lld.is_none() {
                header_lma -= page;
            }
            segments.push(Segment {
                flags: PF_R,
                first: 0,
                last: 0,
                vaddr: if policy.rules.lld.is_some() {
                    header_lma
                } else {
                    o.addr.wrapping_sub(headers_size) & !(page - 1)
                },
                paddr: header_lma,
                offset: 0,
                filesz: headers_size,
                memsz: headers_size,
                align: 0,
            });
            headers_in_first = false;
        }
    }
    // LLD computes its table before removing an empty R-header LOAD. Its
    // file extent remains reserved even when that LOAD is no longer emitted.
    if !declared
        && !policy.headerless
        && segments.is_empty()
        && !headers_in_first
        && policy.rules.lld.is_some()
        && policy.rules.paging == Paging::Demand
        && first.is_some_and(|o| o.perm() != PF_R && (headers_off_code || o.flags & SHF_WRITE != 0))
    {
        let (reserved, width) = policy.header_reserve;
        if reserved != 0 {
            offset += (groups.len() as u64 + 1).saturating_sub(reserved) * width;
        }
    }
    // LLD pads after the last executable LOAD, so earlier permission
    // boundaries sharing its virtual page still map the same file page.
    let last_code =
        (!declared && policy.script.lld && policy.rules.separate_code && policy.rules.paging == Paging::Demand)
            .then(|| groups.iter().rposition(|group| group.iter().any(|&(_, s)| outsecs[s].flags & SHF_EXECINSTR != 0)))
            .flatten();
    for (group_index, group) in groups.iter().enumerate() {
        let (lead_position, lead) = group[0];
        let o = &outsecs[lead];
        let natural_alignment = group.iter().map(|&(_, s)| outsecs[s].align).max().unwrap_or(1);
        let alignment = natural_alignment.max(page);
        let (vaddr, segment_offset) = if headers_in_first && segments.is_empty() {
            // The section goes at the first offset past the headers that
            // its address allows, and the segment starts that far below
            // it: ld refuses a segment that would start below address 0.
            let first = if policy.rules.lld.is_some() {
                o.addr - (header_address - headers_size) / page * page
            } else {
                congruent(headers_size, o.addr, alignment)
            };
            if o.addr < first || o.lma.get() < first {
                return Err(bald_error::invalid_invocation("not enough room for program headers, try linking with -N"));
            }
            (o.addr - first, 0)
        } else {
            (o.addr, congruent(offset, o.addr, alignment))
        };
        let mut segment = Segment {
            flags: 0,
            first: lead_position,
            last: lead_position,
            vaddr,
            paddr: o.lma.get() - (o.addr - vaddr),
            offset: segment_offset,
            // A NOBITS-only first LOAD still carries the file-backed headers.
            filesz: if headers_in_first && segments.is_empty() { headers_size } else { 0 },
            memsz: 0,
            // Under -N/-n the widest section's, as GNU ld and lld say (the
            // offset stays congruent modulo the page, so the image loads).
            align: natural_alignment,
        };
        if !policy.script.lld
            && let Some(physical) = group_physical.get(group_index).copied().flatten()
        {
            segment.paddr = physical;
        }
        // A physical AT base includes the mapped header prefix. Keep that
        // prefix before adjusting the first section's load address.
        let mut lma_end = u128::from(segment.paddr) + u128::from(o.addr - segment.vaddr);
        // A declared LOAD holds the zeros of a NOBITS section ahead of a
        // loaded one in the file, where ld puts the section too.
        let last_loaded = (group.iter()).rposition(|&(_, s)| !outsecs[s].is_nobits());
        for (at, &(position, s)) in group.iter().enumerate() {
            let o = &mut outsecs[s];
            segment.first = segment.first.min(position);
            segment.last = segment.last.max(position);
            // Explicit PHDRS infer readable permissions even for PURECODE,
            // as LLD does; their FLAGS expressions remain authoritative.
            segment.flags |= o.perm_for(policy.rules.lld.is_some() && !declared);
            // GNU ld's -N makes code writable (as lld's makes all RWX).
            if gnu_omagic && o.flags & SHF_EXECINSTR != 0 {
                segment.flags |= PF_W;
            }
            let section_offset = if declared {
                // NOBITS does not consume its AT> region, but does consume
                // space within a declared LOAD before subsequent bytes. TLS NOBITS
                // shares that cursor but consumes no LOAD memory.
                {
                    if !policy.script.lld && u128::from(o.lma.get()) < lma_end {
                        address_diagnostics.push((
                            false,
                            format!("section {}: lma adjusted to {lma_end:#x}", String::from_utf8_lossy(&o.name)),
                        ));
                    }
                    o.lma = Lma::new(u64::try_from(u128::from(o.lma.get()).max(lma_end)).map_err(|_| {
                        bald_error::invalid_invocation("section load address exceeds the address space")
                    })?);
                    lma_end = u128::from(o.lma.get()) + if is_tbss(o) { 0 } else { u128::from(o.size) };
                }
                segment.offset.checked_add(o.lma.get().wrapping_sub(segment.paddr))
            } else {
                o.addr.checked_sub(segment.vaddr).and_then(|delta| segment.offset.checked_add(delta))
            }
            .filter(|start| start.checked_add(o.size).is_some())
            .ok_or_else(|| {
                bald_error::invalid_invocation(format!(
                    "section `{}' can't be allocated in its segment",
                    String::from_utf8_lossy(&o.name)
                ))
            })?;
            if o.is_nobits() {
                let held = declared && !is_tbss(o) && last_loaded.is_some_and(|last| at < last);
                o.offset = FileOffset::new(if held { section_offset } else { offset });
            } else {
                o.offset = FileOffset::new(section_offset);
                let filesz = section_offset + o.size - segment.offset;
                segment.filesz = if declared { segment.filesz.max(filesz) } else { filesz };
                offset = offset.max(section_offset + o.size);
            }
            // `.tbss` takes no room in the segment, not even its address.
            if !is_tbss(o) {
                // `PHDRS` can put a section below its segment's start (the
                // members go by load address); no p_memsz covers it.
                if o.addr < segment.vaddr {
                    return Err(bald_error::invalid_invocation(format!(
                        "section `{}' can't be allocated in its segment: {:#x} is below \
                         the segment's start {:#x}",
                        String::from_utf8_lossy(&o.name),
                        o.addr,
                        segment.vaddr
                    )));
                }
                let end = o.addr + o.size;
                segment.memsz = segment.memsz.max(end - segment.vaddr);
                image_end = image_end.max(end);
            }
        }
        if policy.rules.lld.is_some_and(|s| !s.xosegment) && segment.flags == PF_X {
            segment.flags |= PF_R;
        }
        if policy.script.lld
            && policy.rules.separate_code
            && policy.rules.paging == Paging::Demand
            && segment.flags & PF_X != 0
            && (declared || Some(group_index) == last_code)
        {
            offset = bald_arithmetic::checked_align_up_pow2(offset, page)
                .ok_or_else(|| bald_error::invalid_invocation("code file padding overflows"))?;
        }
        segments.push(segment);
    }
    // Sections outside every segment — empty ones, a lone trailing `.tbss`,
    // and those `PHDRS` put in no LOAD — sit at the end of the loaded file,
    // the loaded ones each at the next offset congruent to its address, as
    // ld places a section it found in no segment.
    let mut grouped = vec![false; outsecs.len()];
    for &(_, s) in groups.iter().flatten() {
        grouped[s] = true;
    }
    for index in order {
        let o = &mut outsecs[*index];
        if o.flags & SHF_ALLOC != 0 && !grouped[index.index()] {
            if o.size != 0 && !o.is_nobits() {
                offset = congruent(offset, o.addr, page);
                o.offset = FileOffset::new(offset);
                offset += o.size;
            } else {
                o.offset = FileOffset::new(offset);
            }
        }
    }
    if declared && policy.script.lld {
        offset = lld::offsets(outsecs, order, headers_size, &policy)?;
    }
    if policy.rules.paging == Paging::OMagic && policy.rules.lld.is_some() {
        for segment in &mut segments {
            segment.flags = PF_R | PF_W | PF_X;
        }
    }
    Ok(Laid { address_diagnostics, segments, file_end: offset, image_end, relro: relro.bounds() })
}

pub type RelroInput = (Option<(u64, u64)>, Option<(u64, u64, u64)>);

/// Final replay mapping and RELRO calculation share the segment policy.
pub fn finish(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outsecs: &mut [OutputSection],
    regions: &[bald_script_symbol_types::snapshots::Region],
    assigned_regions: &[Option<usize>],
    (relro, headers_used): (RelroInput, bool),
    symbols: bald_layout_script_state::ScriptSymbols<'_>,
    arch: bald_elf_types::Arch,
) -> Result<Laid> {
    if !inputs.assign_addresses || inputs.relocatable {
        return Ok(Laid {
            address_diagnostics: Vec::new(),
            segments: Vec::new(),
            file_end: 0,
            image_end: 0,
            relro: None,
        });
    }
    let physical = bald_layout_script_phdr::bases::load_addresses(
        inputs.layout.sections,
        outsecs,
        symbols,
        inputs.layout.object_symbols,
        inputs.headers_size,
        inputs.layout.page,
        arch,
    )?;
    let kept = |(index, o): (usize, &OutputSection)| o.size == 0 && !inputs.stripped_output(index, o);
    let kept_empty: Option<Vec<bool>> = (!inputs.lld).then(|| outsecs.iter().enumerate().map(kept).collect());
    let mut laid = layout_retained(
        outsecs,
        inputs.layout.order,
        inputs.headers_size,
        inputs.layout.base,
        SegmentPolicy {
            anchors: inputs.anchors,
            header_reserve: (inputs.reserved_loads, bald_layout_placement::phdr_size(arch)),
            physical: &physical,
            headerless: inputs.layout.headerless,
            page: inputs.layout.page,
            rules: inputs.layout.segments,
            load_headers: inputs.layout.load_headers || headers_used,
            script: inputs.layout.sections,
            regions,
            assigned_regions,
            relro_padding: relro.1.map(|(from, to, _)| (from, to)),
            kept_empty: kept_empty.as_deref(),
        },
        &inputs.empty_retention,
    )?;
    if inputs.layout.segments.lld.and_then(|lld| lld.relro).is_none() {
        laid.relro =
            bald_layout_script_output::pass::relro_bounds(outsecs, relro, (inputs.gnu_relro_adjusted(), inputs.lld))?;
    }
    Ok(laid)
}
