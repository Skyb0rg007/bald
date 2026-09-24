//! aarch64 range-extension thunks (veneers).
//!
//! A CALL26/JUMP26 branch reaches only ±128 MB. When a call's target lands
//! farther away, the linker inserts a *veneer* — a short
//! `adrp x16, target; add x16, x16, #:lo12:target; br x16` stub near the call
//! — and redirects the branch to it. The stub itself reaches anywhere in
//! ±4 GB, so one hop suffices.
//!
//! Thunks are planned with a forward linear scan. For each executable output
//! section, a batch of call sites is followed by a thunk group at an input
//! section boundary. Calls whose final direct destination is not known yet
//! (including calls to another output section) pessimistically reserve an
//! entry in that group. Because a group is inserted after every call in its
//! batch, its growth cannot invalidate a decision already made by the scan.
//! After the resulting layout is known, an exact scan drops entries that are
//! no longer needed and layout is recomputed once. This grow-then-shrink
//! scheme avoids the traditional whole-layout fixed point.

mod bins;

use bald_elf::{R_AARCH64_CALL26, R_AARCH64_JUMP26, SHF_EXECINSTR};
use bald_elf_arm::branch::thunk_target;
use bald_input_types::{FileRef, GlobalId, SymbolValue};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::DROPPED;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::{DynInfo, Layout, Veneer};
use bald_veneer_routes::VeneerRoutes;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

pub const VENEER_SIZE: u64 = 16;
const REAL_THUNK_MARGIN: u64 = 1024 * 1024;
/// A branch shorter than the range by an eighth of it (16 MiB) stays in
/// range however far the planned islands and section alignment move its
/// ends (Chrome plans three to seven 1 MiB islands). Routing detects a
/// violation and the caller then plans every branch.
const NEAR_SLACK_SHIFT: u32 = 3;

#[derive(Clone, Copy)]
pub struct VeneerLayout<'view, 'link> {
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub values: &'view [&'link [SymbolValue]],
    /// A 32-bit ARM link, whose thunks also change state.
    pub arm: Option<bald_elf_arm::branch::BranchContext>,
    /// A ppc64 link, whose calls may need a thunk at any distance too (see
    /// `bald_reloc_scan_ppc64::calls`); the key says which.
    pub ppc64: Option<bald_ppc64_calls::Calls<'view, 'link>>,
    /// A ppc32 link, whose thunks are longer and whose calls may go through
    /// the PLT.
    pub ppc32: Option<bald_reloc_scan_ppc32::calls::Calls<'view, 'link>>,
    /// A shared library: its calls to preemptible exports branch to their
    /// PLT entries, which may be out of range when the definitions are not.
    pub shared_plt: Option<SharedPlt<'view, 'link>>,
}

#[derive(Clone, Copy)]
pub struct SharedPlt<'view, 'link> {
    pub file_globals: &'view [&'link mut [GlobalId]],
    pub dynamic: &'view DynInfo,
}

impl<'view, 'link> SharedPlt<'view, 'link> {
    /// A shared library's PLT routing; `None` for any other link. (The
    /// ppc64 and ppc32 call plans route through the PLT themselves.)
    pub fn of(
        file_globals: &'view [&'link mut [GlobalId]],
        layout: &'view Layout<'link>,
    ) -> Option<Self> {
        let dynamic = layout.dynamic.info.as_ref()?;
        layout.dynamic.shared.then_some(Self {
            file_globals,
            dynamic,
        })
    }

    /// The PLT entry a shared library's call to global `global` (an index
    /// from the file's first global) of file `file` branches to, when it is
    /// a preemptible export.
    #[inline]
    pub fn entry(&self, outsecs: &[OutputSection], file: usize, global: usize) -> Option<u64> {
        let global = self.file_globals[file][global];
        if !self.dynamic.metadata.preemptible.contains(&global) {
            return None;
        }
        self.dynamic.plt_addr(outsecs, global)
    }
}

#[derive(Clone, Copy)]
pub(crate) struct Call {
    out_sec: OutputSectionId,
    site: u64,
    target: u64,
}

#[inline]
fn in_range(site: u64, target: u64, range: i64) -> bool {
    let distance = target as i128 - site as i128;
    distance >= -(range as i128) && distance < range as i128
}

/// Collect branch relocations in command-line order. Each file is scanned in
/// parallel, while indexed `collect` preserves the order needed to associate
/// a call with its pessimistic plan after layout changes its address.
fn calls(files: &[FileRef], layout: VeneerLayout<'_, '_>) -> anyhow::Result<Vec<Vec<Call>>> {
    let mut by_file = Vec::new();
    calls_into(files, layout, &mut by_file)?;
    Ok(by_file)
}

/// Refill `by_file` with each file's branches, reusing its lists: routing
/// after planning would otherwise allocate another 200 MB for Chrome.
fn calls_into(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    by_file: &mut Vec<Vec<Call>>,
) -> anyhow::Result<()> {
    by_file.resize_with(files.len(), Vec::new);
    by_file
        .par_iter_mut()
        .zip(files)
        .enumerate()
        .map(|(file_idx, (calls, obj))| -> anyhow::Result<()> {
            let placements = &layout.placements[file_idx];
            let values = &layout.values[file_idx];
            calls.clear();
            for (shndx, placement) in placements.iter().enumerate() {
                if placement.out_sec == DROPPED
                    || placement.out_sec == MERGE_SEC
                    || placement.out_sec == EH_FRAME_SEC
                {
                    continue;
                }
                let out_sec = placement
                    .out_sec
                    .output_section()
                    .expect("non-output placements were filtered above");
                let osec = &layout.outsecs[out_sec.index()];
                if osec.flags & SHF_EXECINSTR == 0 {
                    continue;
                }
                let sec_addr = osec.addr + placement.offset;
                if let Some(ppc32) = layout.ppc32 {
                    for rela in obj.relas_for(shndx)? {
                        let Some(addend) = bald_reloc_scan_ppc32::calls::branch_addend(rela) else {
                            continue;
                        };
                        let sym = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                        let Some(value) = values.get(sym).and_then(|value| value.get()) else {
                            continue;
                        };
                        if let Some(callee) = ppc32.callee(file_idx, obj, rela, sym, value) {
                            calls.push(Call {
                                out_sec,
                                site: sec_addr + rela.r_offset,
                                target: callee.wrapping_add_signed(addend),
                            });
                        }
                    }
                    continue;
                }
                if let Some(ppc64) = layout.ppc64 {
                    ppc64.with_files(files).section_calls(
                        file_idx,
                        obj,
                        obj.relas_for(shndx)?,
                        |at, target| {
                            let site = sec_addr + at;
                            calls.push(Call {
                                out_sec,
                                site,
                                target,
                            })
                        },
                    )?;
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    if layout.arm.is_none()
                        && !matches!(rela.rtype(), R_AARCH64_CALL26 | R_AARCH64_JUMP26)
                    {
                        continue;
                    }
                    let sym = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                    let Some(mut value) = values.get(sym).and_then(|value| value.get()) else {
                        continue;
                    };
                    // aarch64 branches to a PLT entry without the addend
                    // (see `bald-output-apply`); ARM keeps its pipeline bias.
                    let mut addend = rela.r_addend;
                    if let Some(shared_plt) = layout.shared_plt
                        && sym >= obj.first_global
                        && let Some(entry) =
                            shared_plt.entry(layout.outsecs, file_idx, sym - obj.first_global)
                    {
                        value = entry;
                        if layout.arm.is_none() {
                            addend = 0;
                        }
                    }
                    let target = match layout.arm {
                        None => (value as i64 + addend) as u64,
                        Some(arm) => {
                            let place = obj.symbols.get(sym).is_some_and(|s| {
                                sym < obj.first_global && s.sym_type() != bald_elf::STT_FUNC
                            });
                            let rtype = rela.rtype();
                            match thunk_target(arm, rtype, value, addend, place) {
                                Some(target) => target,
                                None => continue,
                            }
                        }
                    };
                    calls.push(Call {
                        out_sec,
                        site: sec_addr + rela.r_offset,
                        target,
                    });
                }
            }
            Ok(())
        })
        .collect()
}

/// Consecutive file ranges of about `size` calls each, with the index of
/// their first call. Flattening Chrome's nine million calls cost more than
/// walking them in place.
fn call_chunks(by_file: &[Vec<Call>], size: usize) -> Vec<(std::ops::Range<usize>, usize)> {
    let mut chunks = Vec::new();
    let (mut start, mut base, mut count) = (0, 0, 0);
    for (file, calls) in by_file.iter().enumerate() {
        count += calls.len();
        if count >= size || file + 1 == by_file.len() {
            chunks.push((start..file + 1, base));
            start = file + 1;
            base += count;
            count = 0;
        }
    }
    chunks
}

/// One executable output section containing thunk groups. Positions are
/// offsets in the island-free section; counts are the reserved entries.
#[derive(Clone)]
struct IslandSection {
    output: OutputSectionId,
    positions: Vec<u64>,
    counts: Vec<usize>,
}

/// The injectable thunk groups for one layout pass.
#[derive(Clone, Default)]
pub struct Islands {
    sections: Vec<IslandSection>,
    /// Bytes per thunk: `VENEER_SIZE`, or ppc32's longer ones.
    stride: u64,
}

impl Islands {
    /// Open each thunk group before the input section at its boundary. A
    /// binary search replaces the old per-placement walk over every island.
    pub fn apply(&self, bin: &mut Bin) {
        for section in &self.sections {
            let mut prefix = Vec::with_capacity(section.counts.len() + 1);
            prefix.push(0u64);
            for &count in &section.counts {
                prefix.push(prefix.last().copied().unwrap() + count as u64 * self.stride);
            }
            let total = prefix.last().copied().unwrap_or(0);
            if total == 0 {
                continue;
            }
            bin.placements.par_iter_mut().for_each(|placements| {
                for placement in placements.iter_mut() {
                    if placement.out_sec.output_section() != Some(section.output) {
                        continue;
                    }
                    let groups = section
                        .positions
                        .partition_point(|&position| position <= placement.offset);
                    placement.offset += prefix[groups];
                }
            });
            bin.outsecs.secs[section.output.index()].size += total;
        }
    }

    fn group_addr(&self, outsecs: &[OutputSection], island: IslandRef) -> anyhow::Result<u64> {
        let section = self.sections.get(island.section).ok_or_else(|| {
            bald_error::internal("aarch64 thunk route names a missing output section")
        })?;
        let position = *section
            .positions
            .get(island.group)
            .ok_or_else(|| bald_error::internal("aarch64 thunk route names a missing group"))?;
        let shift = section.counts[..island.group]
            .iter()
            .map(|&count| count as u64 * self.stride)
            .sum::<u64>();
        Ok(outsecs[section.output.index()].addr + position + shift)
    }

    /// Whether the entries the exact route leaves unused are too few to
    /// repay another layout: under 1/256 of the thunked sections' size
    /// (Chrome and Firefox ARM64 leave 0.01-0.2%). They stay as padding.
    pub fn slack_is_negligible(&self, route: &Route, outsecs: &[OutputSection]) -> bool {
        let reserved: usize = self.sections.iter().flat_map(|s| s.counts.iter()).sum();
        let needed: usize = route.counts.iter().flatten().sum();
        let unused = reserved.saturating_sub(needed) as u64 * self.stride;
        let sections: u64 = self
            .sections
            .iter()
            .map(|section| outsecs[section.output.index()].size)
            .sum();
        unused.saturating_mul(256) <= sections
    }

    /// Return a layout with unused pessimistic entries removed. `None` means
    /// the exact scan filled every reservation and no second build is needed.
    pub fn shrink_to(&self, route: &Route) -> anyhow::Result<Option<Self>> {
        if self.sections.len() != route.counts.len() {
            return Err(bald_error::internal(
                "aarch64 thunk cleanup returned the wrong number of output sections",
            ));
        }
        let mut shrunk = self.clone();
        let mut changed = false;
        for (section, routed) in shrunk.sections.iter_mut().zip(&route.counts) {
            if section.counts.len() != routed.len() {
                return Err(bald_error::internal(
                    "aarch64 thunk cleanup returned the wrong number of groups",
                ));
            }
            for (reserved, &needed) in section.counts.iter_mut().zip(routed) {
                if needed > *reserved {
                    return Err(bald_error::internal(format!(
                        "aarch64 linear thunk plan reserved {reserved} entries but needs {needed}"
                    )));
                }
                changed |= needed != *reserved;
                *reserved = needed;
            }
        }
        Ok(changed.then_some(shrunk))
    }
}

#[derive(Clone, Copy)]
struct IslandRef {
    section: usize,
    group: usize,
}

/// Pessimistic grow plan and the group selected for each branch relocation.
pub struct Plan {
    islands: Islands,
    /// Planning's per-file branch lists, refilled by routing.
    calls: std::sync::Mutex<Vec<Vec<Call>>>,
    /// Branches that could not leave the range were left unplanned.
    skipped_near: bool,
    groups: Vec<IslandRef>,
    /// One plus the index in `groups` of each call's group, or zero.
    routes: Vec<u32>,
}

impl Plan {
    pub fn islands(&self) -> &Islands {
        &self.islands
    }
}

/// The last input-section boundary of `output` (or its end) strictly below
/// `limit`. Planning asks this a few times per group, so a parallel scan
/// beats collecting and sorting every boundary of a large section.
fn boundary_below(
    layout: VeneerLayout<'_, '_>,
    output: OutputSectionId,
    limit: u64,
) -> Option<u64> {
    let end = layout.outsecs[output.index()].size;
    layout
        .placements
        .par_iter()
        .filter_map(|placements| {
            placements
                .iter()
                .filter(|placement| placement.out_sec.output_section() == Some(output))
                .map(|placement| placement.offset)
                // ARM thunks start with ARM code, and an ARM link's
                // Thumb sections may be only 2-byte aligned.
                .filter(|&offset| offset < limit && offset.is_multiple_of(4))
                .max()
        })
        .max()
        .max((end < limit && end.is_multiple_of(4)).then_some(end))
}

fn preceding_shift(groups: &IslandSection, offset: u64, stride: u64) -> u64 {
    groups
        .positions
        .iter()
        .zip(&groups.counts)
        .take_while(|(position, _)| **position <= offset)
        .map(|(_, &count)| count as u64 * stride)
        .sum()
}

/// Build a grow-only thunk plan in a single forward scan of each executable
/// output section. A real link keeps 1 MiB for each group's entries; the
/// synthetic small-range tests reserve half their range instead.
///
/// `None` means the island-free layout has no out-of-range branch: the
/// ordinary AArch64 link, like every x86-64 link, needs no thunks.
pub fn plan(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
    skip_near: bool,
) -> anyhow::Result<Option<Plan>> {
    if range <= 0 {
        return Err(bald_error::internal(
            "aarch64 branch range must be positive",
        ));
    }
    let by_file = calls(files, layout)?;
    let total: usize = by_file.iter().map(Vec::len).sum();
    let stride = match layout.ppc32 {
        Some(_) => bald_elf_ppc32::THUNK_SIZE,
        None => VENEER_SIZE,
    };
    if !by_file.par_iter().any(|calls| {
        calls
            .iter()
            .any(|call| !in_range(call.site, call.target, range))
    }) {
        return Ok(None);
    }
    let allocated = bald_veneer_ranges::AllocatedRanges::new(layout.outsecs);
    if u32::try_from(total).is_err() {
        return Err(bald_error::unsupported(
            "more than 4 billion aarch64 branch relocations",
        ));
    }
    // Output sections holding calls, in section order. Each has few groups
    // (Chrome: five across nine million calls), so every group selects its
    // batch with one parallel pass instead of sorting all calls by site.
    let near_limit = if skip_near {
        (range as u64) - ((range as u64) >> NEAR_SLACK_SHIFT)
    } else {
        0
    };
    let far = |call: &Call| call.target.abs_diff(call.site) >= near_limit;
    let mut outputs: Vec<OutputSectionId> = by_file
        .par_iter()
        .flat_map_iter(|calls| calls.iter().filter(|call| far(call)))
        .fold(Vec::new, |mut seen: Vec<OutputSectionId>, call| {
            if !seen.contains(&call.out_sec) {
                seen.push(call.out_sec);
            }
            seen
        })
        .reduce(Vec::new, |mut left, right| {
            for output in right {
                if !left.contains(&output) {
                    left.push(output);
                }
            }
            left
        });
    outputs.sort_unstable_by_key(|output| output.get());

    let range = range as u64;
    let margin = REAL_THUNK_MARGIN.min(range / 2);
    let leading_reach = range - margin;
    // Zeroed in parallel: one thread faulting in every page took 10 ms.
    let mut planned_routes: Vec<u32> = (0..total).into_par_iter().map(|_| 0).collect();
    let mut groups = Vec::new();
    let mut sections = Vec::new();
    let bins = bins::Bins::new(&by_file, &outputs, layout.outsecs, far);

    for output in outputs {
        let osec = &layout.outsecs[output.index()];
        let mut section = IslandSection {
            output,
            positions: Vec::new(),
            counts: Vec::new(),
        };
        let section_index = sections.len();
        // Calls below this offset belong to groups already placed.
        let mut lower = 0u64;

        loop {
            // The earliest remaining call, ties broken by relocation order.
            let first = bins.from(output, lower).find_map(|bin| {
                bin.iter()
                    .filter(|call| call.site.wrapping_sub(osec.addr) >= lower)
                    .min_by_key(|call| (call.site, call.index))
            });
            let Some(first) = first else {
                break;
            };
            let first_offset = first.site.checked_sub(osec.addr).ok_or_else(|| {
                bald_error::internal("aarch64 branch site precedes its output section")
            })?;
            // The farthest boundary strictly after the first site and within
            // the leading reach.
            let reach = first_offset.saturating_add(leading_reach);
            let mut group_position = boundary_below(layout, output, reach)
                .filter(|&position| position > first_offset)
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "aarch64 branch at {:#x} to {:#x} is out of range and no thunk \
                         boundary is reachable — an input section exceeds the {range}-byte \
                         branch range",
                        first.site,
                        first.target,
                    )
                })?;

            let (needed_calls, count) = loop {
                // All calls in a batch see the same already-finalized groups, so
                // their relocation decisions are data-parallel.
                let needed_calls: Vec<&bins::Binned> = bins
                    .between(output, lower, group_position)
                    .par_iter()
                    .filter(|call| {
                        let site_offset = call.site.wrapping_sub(osec.addr);
                        if site_offset < lower || site_offset >= group_position {
                            return false;
                        }
                        // Destinations before the leading cursor have their final
                        // address: every group which can move them is already
                        // fixed. Everything else is conservatively thunked.
                        let known_direct = allocated
                            .local_target_offset(output, osec, call.target)
                            .filter(|&target_offset| target_offset < group_position)
                            .is_some_and(|target_offset| {
                                let final_site =
                                    call.site + preceding_shift(&section, site_offset, stride);
                                let final_target = osec.addr
                                    + target_offset
                                    + preceding_shift(&section, target_offset, stride);
                                in_range(final_site, final_target, range as i64)
                            });
                        !known_direct
                    })
                    .collect();

                let count = distinct_keys(&needed_calls, |call| call.target).len();
                let bytes = count as u64 * stride;
                if bytes <= margin {
                    break (needed_calls, count);
                }
                // A dense batch can need more stubs than its reserved gap.
                // Move the boundary earlier and split it instead of rejecting
                // a valid image. Each retry strictly shortens the batch.
                let midpoint = first_offset + (group_position - first_offset) / 2;
                let Some(position) =
                    boundary_below(layout, output, midpoint + 1).filter(|&p| p > first_offset)
                else {
                    return Err(anyhow::anyhow!(
                        "aarch64 thunk group at {:#x} needs {bytes} bytes, exceeding its \
                         {margin}-byte reserved margin with no earlier input boundary",
                        osec.addr + group_position,
                    ));
                };
                group_position = position;
            };
            if !needed_calls.is_empty() {
                let island = IslandRef {
                    section: section_index,
                    group: section.positions.len(),
                };
                section.positions.push(group_position);
                section.counts.push(count);
                groups.push(island);
                let id = groups.len() as u32;
                let routes = bald_parallel_write::SharedMut::new(&mut planned_routes);
                needed_calls.par_iter().for_each(|call| {
                    // SAFETY: each call index occurs once in one batch, and
                    // batches are disjoint site ranges.
                    unsafe { routes.write(call.index as usize, id) };
                });
            }
            lower = group_position;
        }
        if !section.positions.is_empty() {
            sections.push(section);
        }
    }

    Ok(Some(Plan {
        islands: Islands { sections, stride },
        calls: std::sync::Mutex::new(by_file),
        skipped_near: skip_near,
        groups,
        routes: planned_routes,
    }))
}

/// Exact routing result for a concrete layout.
pub struct Route {
    counts: Vec<Vec<usize>>,
    groups: Vec<RoutedGroup>,
}

/// One planned thunk group's out-of-range (site, target) branches, in
/// relocation order across `parts`, and its targets in order of first use.
struct RoutedGroup {
    island: IslandRef,
    parts: Vec<Vec<(u64, u64)>>,
    targets: Vec<u64>,
}

/// Scan a concrete layout and retain only branches that are actually out of
/// range. Each one uses the forward group chosen during pessimistic planning.
/// `None` means a branch the plan skipped as near went out of range.
pub fn route(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
    plan: &Plan,
) -> anyhow::Result<Option<Route>> {
    let mut by_file = plan
        .calls
        .lock()
        .unwrap_or_else(std::sync::PoisonError::into_inner);
    calls_into(files, layout, &mut by_file)?;
    let by_file = &*by_file;
    let total: usize = by_file.iter().map(Vec::len).sum();
    if total != plan.routes.len() {
        return Err(bald_error::internal(
            "aarch64 branch relocation order changed during thunk layout",
        ));
    }
    // Chunks bucket their branches by planned group, so each group's
    // branches stay in relocation order without sorting them all.
    let size = total.div_ceil(rayon::current_num_threads()).max(1 << 14);
    let parts = call_chunks(by_file, size)
        .into_par_iter()
        .map(|(files, base)| {
            let mut buckets = vec![Vec::new(); plan.groups.len()];
            let calls = by_file[files].iter().flatten();
            for (call, &planned) in calls.zip(&plan.routes[base..]) {
                if in_range(call.site, call.target, range) {
                    continue;
                }
                if planned == 0 && plan.skipped_near {
                    return Ok(None);
                }
                let group = (planned as usize)
                    .checked_sub(1)
                    .filter(|&group| group < plan.groups.len())
                    .ok_or_else(|| {
                        bald_error::internal(format!(
                            "aarch64 branch at {:#x} became out of range after its batch was \
                             finalized",
                            call.site,
                        ))
                    })?;
                let island = plan.groups[group];
                let section = plan.islands.sections.get(island.section).ok_or_else(|| {
                    bald_error::internal("aarch64 thunk plan lost an output section")
                })?;
                if section.output != call.out_sec {
                    return Err(bald_error::internal(
                        "aarch64 thunk plan routed a branch through another output section",
                    ));
                }
                buckets[group].push((call.site, call.target));
            }
            Ok(Some(buckets))
        })
        .collect::<anyhow::Result<Option<Vec<_>>>>()?;
    let Some(mut parts) = parts else {
        return Ok(None);
    };
    let mut by_group: Vec<Vec<Vec<(u64, u64)>>> = vec![Vec::new(); plan.groups.len()];
    for part in &mut parts {
        for (group, branches) in by_group.iter_mut().zip(part.drain(..)) {
            if !branches.is_empty() {
                group.push(branches);
            }
        }
    }
    let groups: Vec<RoutedGroup> = by_group
        .into_par_iter()
        .zip(&plan.groups)
        .map(|(parts, &island)| RoutedGroup {
            island,
            targets: first_use_targets(&parts),
            parts,
        })
        .collect();
    let mut counts: Vec<Vec<usize>> = plan
        .islands
        .sections
        .iter()
        .map(|section| vec![0; section.positions.len()])
        .collect();
    for group in &groups {
        counts[group.island.section][group.island.group] = group.targets.len();
    }
    Ok(Some(Route { counts, groups }))
}

/// A group's distinct targets, ordered by their first branch. A group has
/// few distinct targets (Chrome: under 20k for 1.4M calls), so each part
/// records its targets' first positions and parts merge in order.
fn first_use_targets(parts: &[Vec<(u64, u64)>]) -> Vec<u64> {
    let locals: Vec<Vec<(u64, usize)>> = parts
        .par_iter()
        .map(|part| {
            let mut seen: FxHashMap<u64, usize> = FxHashMap::default();
            for (offset, &(_, target)) in part.iter().enumerate() {
                seen.entry(target).or_insert(offset);
            }
            seen.into_iter().collect()
        })
        .collect();
    let mut firsts: FxHashMap<u64, (usize, usize)> = FxHashMap::default();
    for (part, local) in locals.into_iter().enumerate() {
        for (target, offset) in local {
            firsts.entry(target).or_insert((part, offset));
        }
    }
    let mut by_first: Vec<((usize, usize), u64)> = firsts
        .into_iter()
        .map(|(target, first)| (first, target))
        .collect();
    by_first.sort_unstable();
    by_first.into_iter().map(|(_, target)| target).collect()
}

/// The distinct keys of `items`. Thunk groups have few distinct targets
/// among many calls, so per-chunk sets merge far faster than sorting.
fn distinct_keys<T: Sync, K: Copy + Eq + std::hash::Hash + Send>(
    items: &[T],
    key: impl Fn(&T) -> K + Sync,
) -> rustc_hash::FxHashSet<K> {
    let chunk = items
        .len()
        .div_ceil(rayon::current_num_threads())
        .max(1 << 14);
    items
        .par_chunks(chunk)
        .map(|part| part.iter().map(&key).collect::<rustc_hash::FxHashSet<K>>())
        .reduce(rustc_hash::FxHashSet::default, |left, right| {
            let (mut larger, smaller) = if left.len() < right.len() {
                (right, left)
            } else {
                (left, right)
            };
            larger.extend(smaller);
            larger
        })
}

/// One thunk group's (site, veneer) redirects and its veneers by target.
type GroupRoutes = (Vec<(u64, u64)>, Vec<Veneer>);

/// Materialize the exact veneer tables and site-to-veneer redirects for the
/// final layout. Unused capacity is harmless padding; exact reachability and
/// the planner's capacity bound are checked before anything is emitted.
pub fn finalize(
    outsecs: &[OutputSection],
    veneers: &mut Vec<Veneer>,
    veneer_route: &mut VeneerRoutes,
    islands: &Islands,
    route: &Route,
    range: i64,
) -> anyhow::Result<()> {
    if !veneer_route.is_empty() {
        return Err(bald_error::internal(
            "aarch64 veneer redirects were finalized twice",
        ));
    }
    // Groups are independent and already in (section, group) order.
    let groups = route
        .groups
        .par_iter()
        .map(|group| group_routes(outsecs, islands, group, range))
        .collect::<Vec<_>>();
    let mut redirects = Vec::with_capacity(groups.len());
    for group in groups {
        let (group_redirects, group_veneers) = group?;
        redirects.push(group_redirects);
        veneers.extend(group_veneers);
    }
    *veneer_route = VeneerRoutes::from_parts(&redirects);
    Ok(())
}

/// A group's targets take slots in order of their first branch.
fn group_routes(
    outsecs: &[OutputSection],
    islands: &Islands,
    group: &RoutedGroup,
    range: i64,
) -> anyhow::Result<GroupRoutes> {
    if group.targets.is_empty() {
        return Ok((Vec::new(), Vec::new()));
    }
    let capacity = islands.sections[group.island.section].counts[group.island.group];
    if group.targets.len() > capacity {
        return Err(bald_error::internal(format!(
            "aarch64 thunk group reserved {capacity} entries but needs more"
        )));
    }
    let base = islands.group_addr(outsecs, group.island)?;
    let slots: FxHashMap<u64, u64> = group
        .targets
        .iter()
        .enumerate()
        .map(|(slot, &target)| (target, base + slot as u64 * islands.stride))
        .collect();
    let redirects: Vec<(u64, u64)> = group
        .parts
        .par_iter()
        .flat_map_iter(|part| part.iter().map(|&(site, target)| (site, slots[&target])))
        .collect();
    if let Some(&(site, address)) = redirects
        .par_iter()
        .find_first(|&&(site, address)| !in_range(site, address, range))
    {
        return Err(bald_error::internal(format!(
            "aarch64 veneer at {address:#x} is out of range of the branch at {site:#x}"
        )));
    }
    let mut group_veneers: Vec<Veneer> = slots
        .into_iter()
        .map(|(target, address)| Veneer::new(address, target))
        .collect();
    group_veneers.sort_unstable_by_key(|veneer| veneer.target);
    Ok((redirects, group_veneers))
}
