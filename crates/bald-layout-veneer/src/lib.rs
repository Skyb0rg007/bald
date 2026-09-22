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

use bald_elf::{R_AARCH64_CALL26, R_AARCH64_JUMP26, SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::{FileRef, SymbolValue};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::DROPPED;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::Veneer;
use bald_veneer_routes::VeneerRoutes;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

pub const VENEER_SIZE: u64 = 16;
const REAL_THUNK_MARGIN: u64 = 1024 * 1024;

#[derive(Clone, Copy)]
pub struct VeneerLayout<'view, 'link> {
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub values: &'view [&'link [SymbolValue]],
}

#[derive(Clone, Copy)]
struct Call {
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
fn calls(files: &[FileRef], layout: VeneerLayout<'_, '_>) -> anyhow::Result<Vec<Call>> {
    let by_file: Vec<anyhow::Result<Vec<Call>>> = files
        .par_iter()
        .enumerate()
        .map(|(file_idx, obj)| {
            let placements = &layout.placements[file_idx];
            let values = &layout.values[file_idx];
            let mut calls = Vec::new();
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
                for rela in obj.relas_for(shndx)? {
                    if !matches!(rela.rtype(), R_AARCH64_CALL26 | R_AARCH64_JUMP26) {
                        continue;
                    }
                    let sym = bald_input_types::SymbolId::from_u32(rela.sym()).index();
                    let Some(value) = values.get(sym).and_then(|value| value.get()) else {
                        continue;
                    };
                    calls.push(Call {
                        out_sec,
                        site: sec_addr + rela.r_offset,
                        target: (value as i64 + rela.r_addend) as u64,
                    });
                }
            }
            Ok(calls)
        })
        .collect();

    Ok(bald_parallel_write::par_flatten(
        by_file.into_iter().collect::<anyhow::Result<Vec<_>>>()?,
    ))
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
}

impl Islands {
    /// Open each thunk group before the input section at its boundary. A
    /// binary search replaces the old per-placement walk over every island.
    pub fn apply(&self, bin: &mut Bin) {
        for section in &self.sections {
            let mut prefix = Vec::with_capacity(section.counts.len() + 1);
            prefix.push(0u64);
            for &count in &section.counts {
                prefix.push(prefix.last().copied().unwrap() + count as u64 * VENEER_SIZE);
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
            .map(|&count| count as u64 * VENEER_SIZE)
            .sum::<u64>();
        Ok(outsecs[section.output.index()].addr + position + shift)
    }

    /// Whether the entries the exact route leaves unused are too few to
    /// repay another layout: under 1/256 of the thunked sections' size
    /// (Chrome and Firefox ARM64 leave 0.01-0.2%). They stay as padding.
    pub fn slack_is_negligible(&self, route: &Route, outsecs: &[OutputSection]) -> bool {
        let reserved: usize = self.sections.iter().flat_map(|s| s.counts.iter()).sum();
        let needed: usize = route.counts.iter().flatten().sum();
        let unused = reserved.saturating_sub(needed) as u64 * VENEER_SIZE;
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
    routes: Vec<Option<IslandRef>>,
}

impl Plan {
    pub fn islands(&self) -> &Islands {
        &self.islands
    }
}

fn candidate_positions(layout: VeneerLayout<'_, '_>, output: OutputSectionId) -> Vec<u64> {
    let mut positions: Vec<u64> = layout
        .placements
        .par_iter()
        .flat_map_iter(|placements| {
            placements
                .iter()
                .filter(move |placement| placement.out_sec.output_section() == Some(output))
                .map(|placement| placement.offset)
        })
        .collect();
    positions.push(layout.outsecs[output.index()].size);
    positions.par_sort_unstable();
    positions.dedup();
    positions
}

fn preceding_shift(groups: &IslandSection, offset: u64) -> u64 {
    groups
        .positions
        .iter()
        .zip(&groups.counts)
        .take_while(|(position, _)| **position <= offset)
        .map(|(_, &count)| count as u64 * VENEER_SIZE)
        .sum()
}

/// Count allocated sections containing an address with two binary searches.
/// Debug outputs can contain many thousands of sections; rescanning all of
/// them for each branch makes thunk planning quadratic in the input size.
struct AllocatedRanges {
    starts: Vec<u64>,
    ends: Vec<u64>,
}

impl AllocatedRanges {
    fn new(outsecs: &[OutputSection]) -> Self {
        let mut starts = Vec::new();
        let mut ends = Vec::new();
        for section in outsecs {
            let end = section.addr.saturating_add(section.size);
            if section.flags & SHF_ALLOC != 0 && section.addr < end {
                starts.push(section.addr);
                ends.push(end);
            }
        }
        starts.sort_unstable();
        ends.sort_unstable();
        Self { starts, ends }
    }

    fn unique(&self, target: u64) -> bool {
        let begun = self.starts.partition_point(|&start| start <= target);
        let ended = self.ends.partition_point(|&end| end <= target);
        begun - ended == 1
    }

    /// Overlapping script sections must still be treated as cross-section
    /// calls because their relative movement is not known.
    fn local_target_offset(&self, source: &OutputSection, target: u64) -> Option<u64> {
        (source.flags & SHF_ALLOC != 0
            && target >= source.addr
            && target < source.addr.saturating_add(source.size)
            && self.unique(target))
        .then(|| target - source.addr)
    }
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
) -> anyhow::Result<Option<Plan>> {
    if range <= 0 {
        return Err(bald_error::internal(
            "aarch64 branch range must be positive",
        ));
    }
    let calls = calls(files, layout)?;
    if !calls
        .par_iter()
        .any(|call| !in_range(call.site, call.target, range))
    {
        return Ok(None);
    }
    let allocated = AllocatedRanges::new(layout.outsecs);
    if u32::try_from(calls.len()).is_err() {
        return Err(bald_error::unsupported(
            "more than 4 billion aarch64 branch relocations",
        ));
    }
    // Output sections holding calls, in section order. Each has few groups
    // (Chrome: five across nine million calls), so every group selects its
    // batch with one parallel pass instead of sorting all calls by site.
    let mut outputs: Vec<OutputSectionId> = calls
        .par_iter()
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
    let mut planned_routes = vec![None; calls.len()];
    let mut sections = Vec::new();

    for output in outputs {
        let osec = &layout.outsecs[output.index()];
        let candidates = candidate_positions(layout, output);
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
            let first = calls
                .par_iter()
                .enumerate()
                .filter(|(_, call)| {
                    call.out_sec == output && call.site.wrapping_sub(osec.addr) >= lower
                })
                .map(|(index, call)| (call.site, index))
                .min();
            let Some((_, first_index)) = first else {
                break;
            };
            let first = calls[first_index];
            let first_offset = first.site.checked_sub(osec.addr).ok_or_else(|| {
                bald_error::internal("aarch64 branch site precedes its output section")
            })?;
            // The farthest boundary strictly after the first site and within
            // the leading reach.
            let reach = first_offset.saturating_add(leading_reach);
            let mut group_position = candidates
                [..candidates.partition_point(|&position| position < reach)]
                .last()
                .copied()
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
                let needed_calls: Vec<u32> = calls
                    .par_iter()
                    .enumerate()
                    .filter(|&(_, call)| {
                        if call.out_sec != output {
                            return false;
                        }
                        let site_offset = call.site.wrapping_sub(osec.addr);
                        if site_offset < lower || site_offset >= group_position {
                            return false;
                        }
                        // Destinations before the leading cursor have their final
                        // address: every group which can move them is already
                        // fixed. Everything else is conservatively thunked.
                        let known_direct = allocated
                            .local_target_offset(osec, call.target)
                            .filter(|&target_offset| target_offset < group_position)
                            .is_some_and(|target_offset| {
                                let final_site = call.site + preceding_shift(&section, site_offset);
                                let final_target = osec.addr
                                    + target_offset
                                    + preceding_shift(&section, target_offset);
                                in_range(final_site, final_target, range as i64)
                            });
                        !known_direct
                    })
                    .map(|(index, _)| index as u32)
                    .collect();

                let count =
                    distinct_keys(&needed_calls, |&index| calls[index as usize].target).len();
                let bytes = count as u64 * VENEER_SIZE;
                if bytes <= margin {
                    break (needed_calls, count);
                }
                // A dense batch can need more stubs than its reserved gap.
                // Move the boundary earlier and split it instead of rejecting
                // a valid image. Each retry strictly shortens the batch.
                let midpoint = first_offset + (group_position - first_offset) / 2;
                let earlier = candidates.partition_point(|&position| position <= midpoint);
                let Some(&position) = earlier
                    .checked_sub(1)
                    .and_then(|i| candidates.get(i))
                    .filter(|&&p| p > first_offset)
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
                let routes = bald_parallel_write::SharedMut::new(&mut planned_routes);
                needed_calls.par_iter().for_each(|&index| {
                    // SAFETY: each call index occurs once in one batch, and
                    // batches are disjoint site ranges.
                    unsafe { routes.write(index as usize, Some(island)) };
                });
            }
            lower = group_position;
        }
        if !section.positions.is_empty() {
            sections.push(section);
        }
    }

    Ok(Some(Plan {
        islands: Islands { sections },
        routes: planned_routes,
    }))
}

/// Exact routing result for a concrete layout.
pub struct Route {
    counts: Vec<Vec<usize>>,
    routes: Vec<(u64, IslandRef, u64)>,
}

/// Scan a concrete layout and retain only branches that are actually out of
/// range. Each one uses the forward group chosen during pessimistic planning.
pub fn route(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
    plan: &Plan,
) -> anyhow::Result<Route> {
    let calls = calls(files, layout)?;
    if calls.len() != plan.routes.len() {
        return Err(bald_error::internal(
            "aarch64 branch relocation order changed during thunk layout",
        ));
    }
    let routes = calls
        .par_iter()
        .zip(&plan.routes)
        .filter(|(call, _)| !in_range(call.site, call.target, range))
        .map(|(call, planned)| {
            let island = planned.ok_or_else(|| {
                bald_error::internal(format!(
                    "aarch64 branch at {:#x} became out of range after its batch was finalized",
                    call.site,
                ))
            })?;
            let section =
                plan.islands.sections.get(island.section).ok_or_else(|| {
                    bald_error::internal("aarch64 thunk plan lost an output section")
                })?;
            if section.output != call.out_sec {
                return Err(bald_error::internal(
                    "aarch64 thunk plan routed a branch through another output section",
                ));
            }
            Ok((call.site, island, call.target))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    // Each group needs one entry per distinct target. Number groups densely
    // so one packed key sorts (group, target) in contiguous memory.
    let mut first_group = Vec::with_capacity(plan.islands.sections.len());
    let mut groups = 0u64;
    for section in &plan.islands.sections {
        first_group.push(groups);
        groups += section.positions.len() as u64;
    }
    let distinct = distinct_keys(&routes, |&(_, island, target)| {
        let group = first_group[island.section] + island.group as u64;
        (u128::from(group) << 64) | u128::from(target)
    });
    let mut counts: Vec<Vec<usize>> = plan
        .islands
        .sections
        .iter()
        .map(|section| vec![0; section.positions.len()])
        .collect();
    for key in distinct {
        let group = (key >> 64) as u64;
        let section = first_group.partition_point(|&first| first <= group) - 1;
        counts[section][(group - first_group[section]) as usize] += 1;
    }
    Ok(Route { counts, routes })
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
    // Visit each group's branches in route order, which fixes the order in
    // which its targets take slots. Groups are independent.
    let mut order: Vec<usize> = (0..route.routes.len()).collect();
    order.par_sort_by_key(|&index| {
        let (_, island, _) = route.routes[index];
        (island.section, island.group)
    });
    let runs: Vec<&[usize]> = order
        .chunk_by(|&a, &b| {
            let (a, b) = (route.routes[a].1, route.routes[b].1);
            (a.section, a.group) == (b.section, b.group)
        })
        .collect();
    let groups = runs
        .into_par_iter()
        .map(|run| group_routes(outsecs, islands, route, run, range))
        .collect::<Vec<_>>();
    let mut redirects = Vec::with_capacity(route.routes.len());
    for group in groups {
        let (group_redirects, group_veneers) = group?;
        redirects.extend(group_redirects);
        veneers.extend(group_veneers);
    }
    *veneer_route = VeneerRoutes::from_pairs(&redirects);
    Ok(())
}

/// A group's targets take slots in order of their first branch in `run`.
fn group_routes(
    outsecs: &[OutputSection],
    islands: &Islands,
    route: &Route,
    run: &[usize],
    range: i64,
) -> anyhow::Result<GroupRoutes> {
    let island = route.routes[run[0]].1;
    let capacity = islands.sections[island.section].counts[island.group];
    let base = islands.group_addr(outsecs, island)?;
    // A group has few distinct targets (Chrome: under 20k for 1.4M calls).
    // Each chunk records its targets' first positions; chunks merged in
    // order keep the earliest position of every target.
    let chunk = run
        .len()
        .div_ceil(rayon::current_num_threads())
        .max(1 << 14);
    let locals: Vec<Vec<(u64, usize)>> = run
        .par_chunks(chunk)
        .enumerate()
        .map(|(part, indices)| {
            let mut seen: FxHashMap<u64, usize> = FxHashMap::default();
            for (offset, &index) in indices.iter().enumerate() {
                seen.entry(route.routes[index].2)
                    .or_insert(part * chunk + offset);
            }
            seen.into_iter().collect()
        })
        .collect();
    let mut firsts: FxHashMap<u64, usize> = FxHashMap::default();
    for local in locals {
        for (target, position) in local {
            firsts
                .entry(target)
                .and_modify(|first| *first = (*first).min(position))
                .or_insert(position);
        }
    }
    if firsts.len() > capacity {
        return Err(bald_error::internal(format!(
            "aarch64 thunk group reserved {capacity} entries but needs more"
        )));
    }
    // Slot numbers follow first use.
    let mut by_first: Vec<(usize, u64)> = firsts
        .into_iter()
        .map(|(target, position)| (position, target))
        .collect();
    by_first.sort_unstable();
    let slots: FxHashMap<u64, u64> = by_first
        .iter()
        .enumerate()
        .map(|(slot, &(_, target))| (target, base + slot as u64 * VENEER_SIZE))
        .collect();
    let redirects: Vec<(u64, u64)> = run
        .par_iter()
        .map(|&index| {
            let (site, _, target) = route.routes[index];
            (site, slots[&target])
        })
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

#[cfg(test)]
mod tests {
    use super::AllocatedRanges;

    #[test]
    fn range_index_preserves_half_open_overlap_semantics() {
        let ranges = [(0, 10), (10, 20), (12, 15), (12, 15), (30, u64::MAX)];
        let mut index = AllocatedRanges {
            starts: ranges.iter().map(|&(start, _)| start).collect(),
            ends: ranges.iter().map(|&(_, end)| end).collect(),
        };
        index.starts.sort_unstable();
        index.ends.sort_unstable();
        for target in (0..40).chain([u64::MAX - 1, u64::MAX]) {
            let count = ranges
                .iter()
                .filter(|&&(start, end)| start <= target && target < end)
                .count();
            assert_eq!(index.unique(target), count == 1, "address {target}");
        }
    }
}
