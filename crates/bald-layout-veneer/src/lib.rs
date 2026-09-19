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

use std::collections::BTreeMap;

use bald_elf::{R_AARCH64_CALL26, R_AARCH64_JUMP26, SHF_ALLOC, SHF_EXECINSTR};
use bald_input_types::{FileRef, SymbolValue};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::DROPPED;
use bald_layout_placement::EH_FRAME_SEC;
use bald_layout_placement::MERGE_SEC;
use bald_layout_placement::Placement;
use bald_layout_types::Veneer;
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

    let mut all = Vec::new();
    for file in by_file {
        all.extend(file?);
    }
    Ok(all)
}

/// Whether the island-free layout has any branch that requires thunk
/// planning. The ordinary AArch64 link, like every x86-64 link, stops here.
pub fn has_out_of_range(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
) -> anyhow::Result<bool> {
    Ok(calls(files, layout)?
        .into_iter()
        .any(|call| !in_range(call.site, call.target, range)))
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
            for placements in &mut bin.placements {
                for placement in placements.iter_mut() {
                    if placement.out_sec.output_section() != Some(section.output) {
                        continue;
                    }
                    let groups = section
                        .positions
                        .partition_point(|&position| position <= placement.offset);
                    placement.offset += prefix[groups];
                }
            }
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
    let mut positions = Vec::new();
    for placements in layout.placements {
        for placement in placements.iter() {
            if placement.out_sec.output_section() == Some(output) {
                positions.push(placement.offset);
            }
        }
    }
    positions.push(layout.outsecs[output.index()].size);
    positions.sort_unstable();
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

/// Return the target's offset only when its address belongs unambiguously to
/// the source output section. Overlapping linker-script sections must be
/// treated like cross-section calls: their relative movement is not known.
fn local_target_offset(
    outsecs: &[OutputSection],
    source: OutputSectionId,
    target: u64,
) -> Option<u64> {
    let mut containing = None;
    for (index, section) in outsecs.iter().enumerate() {
        if section.flags & SHF_ALLOC != 0
            && target >= section.addr
            && target < section.addr.saturating_add(section.size)
        {
            if containing.is_some() {
                return None;
            }
            containing = Some(OutputSectionId::from_usize_unchecked(index));
        }
    }
    (containing == Some(source)).then(|| target - outsecs[source.index()].addr)
}

/// Build a grow-only thunk plan in a single forward scan of each executable
/// output section. A real link keeps 1 MiB for each group's entries; the
/// synthetic small-range tests reserve half their range instead.
pub fn plan(files: &[FileRef], layout: VeneerLayout<'_, '_>, range: i64) -> anyhow::Result<Plan> {
    if range <= 0 {
        return Err(bald_error::internal(
            "aarch64 branch range must be positive",
        ));
    }
    let calls = calls(files, layout)?;
    let mut by_section = vec![Vec::<usize>::new(); layout.outsecs.len()];
    for (index, call) in calls.iter().enumerate() {
        by_section[call.out_sec.index()].push(index);
    }
    for indices in &mut by_section {
        indices.sort_unstable_by_key(|&index| (calls[index].site, index));
    }

    let range = range as u64;
    let margin = REAL_THUNK_MARGIN.min(range / 2);
    let leading_reach = range - margin;
    let mut planned_routes = vec![None; calls.len()];
    let mut sections = Vec::new();

    for (output_index, indices) in by_section.into_iter().enumerate() {
        if indices.is_empty() {
            continue;
        }
        let output = OutputSectionId::from_usize_unchecked(output_index);
        let osec = &layout.outsecs[output_index];
        let candidates = candidate_positions(layout, output);
        let mut section = IslandSection {
            output,
            positions: Vec::new(),
            counts: Vec::new(),
        };
        let section_index = sections.len();
        let mut cursor = 0usize;

        while cursor < indices.len() {
            let first = calls[indices[cursor]];
            let first_offset = first.site.checked_sub(osec.addr).ok_or_else(|| {
                bald_error::internal("aarch64 branch site precedes its output section")
            })?;
            let group_position = candidates
                .iter()
                .copied()
                .take_while(|&position| {
                    position <= first_offset
                        || position.saturating_sub(first_offset) < leading_reach
                })
                .filter(|&position| position > first_offset)
                .last()
                .ok_or_else(|| {
                    anyhow::anyhow!(
                        "aarch64 branch at {:#x} to {:#x} is out of range and no thunk \
                         boundary is reachable — an input section exceeds the {range}-byte \
                         branch range",
                        first.site,
                        first.target,
                    )
                })?;

            let mut next = cursor;
            while next < indices.len() && calls[indices[next]].site - osec.addr < group_position {
                next += 1;
            }
            // All calls in a batch see the same already-finalized groups, so
            // their relocation decisions are data-parallel.
            let needed_calls: Vec<usize> = indices[cursor..next]
                .par_iter()
                .copied()
                .filter(|&call_index| {
                    let call = calls[call_index];
                    let site_offset = call.site - osec.addr;
                    // Destinations before the leading cursor have their final
                    // address: every group which can move them is already
                    // fixed. Everything else is conservatively thunked.
                    let known_direct = local_target_offset(layout.outsecs, output, call.target)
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
                .collect();

            if !needed_calls.is_empty() {
                let targets: BTreeMap<u64, ()> = needed_calls
                    .iter()
                    .map(|&call_index| (calls[call_index].target, ()))
                    .collect();
                let count = targets.len();
                let bytes = count as u64 * VENEER_SIZE;
                if bytes > margin {
                    return Err(anyhow::anyhow!(
                        "aarch64 thunk group at {:#x} needs {bytes} bytes, exceeding its \
                         {margin}-byte reserved margin",
                        osec.addr + group_position,
                    ));
                }
                let group = section.positions.len();
                section.positions.push(group_position);
                section.counts.push(count);
                for call_index in needed_calls {
                    planned_routes[call_index] = Some(IslandRef {
                        section: section_index,
                        group,
                    });
                }
            }
            cursor = next;
        }
        if !section.positions.is_empty() {
            sections.push(section);
        }
    }

    Ok(Plan {
        islands: Islands { sections },
        routes: planned_routes,
    })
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
    let mut targets: Vec<Vec<BTreeMap<u64, ()>>> = plan
        .islands
        .sections
        .iter()
        .map(|section| vec![BTreeMap::new(); section.positions.len()])
        .collect();
    let mut routes = Vec::new();
    for (index, call) in calls.into_iter().enumerate() {
        if in_range(call.site, call.target, range) {
            continue;
        }
        let island = plan.routes[index].ok_or_else(|| {
            bald_error::internal(format!(
                "aarch64 branch at {:#x} became out of range after its batch was finalized",
                call.site,
            ))
        })?;
        let section = plan
            .islands
            .sections
            .get(island.section)
            .ok_or_else(|| bald_error::internal("aarch64 thunk plan lost an output section"))?;
        if section.output != call.out_sec {
            return Err(bald_error::internal(
                "aarch64 thunk plan routed a branch through another output section",
            ));
        }
        targets[island.section][island.group].insert(call.target, ());
        routes.push((call.site, island, call.target));
    }
    let counts = targets
        .into_iter()
        .map(|section| section.into_iter().map(|group| group.len()).collect())
        .collect();
    Ok(Route { counts, routes })
}

/// Materialize the exact veneer tables and site-to-veneer redirects for the
/// final layout. Unused capacity is harmless padding; exact reachability and
/// the planner's capacity bound are checked before anything is emitted.
pub fn finalize(
    outsecs: &[OutputSection],
    veneers: &mut Vec<Veneer>,
    veneer_route: &mut FxHashMap<u64, u64>,
    islands: &Islands,
    route: &Route,
    range: i64,
) -> anyhow::Result<()> {
    let mut slots: Vec<Vec<BTreeMap<u64, u64>>> = islands
        .sections
        .iter()
        .map(|section| vec![BTreeMap::new(); section.positions.len()])
        .collect();

    for &(site, island, target) in &route.routes {
        let group = &mut slots[island.section][island.group];
        let address = if let Some(&address) = group.get(&target) {
            address
        } else {
            let capacity = islands.sections[island.section].counts[island.group];
            if group.len() >= capacity {
                return Err(bald_error::internal(format!(
                    "aarch64 thunk group reserved {capacity} entries but needs more"
                )));
            }
            let address = islands.group_addr(outsecs, island)? + group.len() as u64 * VENEER_SIZE;
            group.insert(target, address);
            address
        };
        if !in_range(site, address, range) {
            return Err(bald_error::internal(format!(
                "aarch64 veneer at {address:#x} is out of range of the branch at {site:#x}"
            )));
        }
        veneer_route.insert(site, address);
    }

    for section in slots {
        for group in section {
            for (&target, &address) in &group {
                veneers.push(Veneer::new(address, target));
            }
        }
    }
    Ok(())
}
