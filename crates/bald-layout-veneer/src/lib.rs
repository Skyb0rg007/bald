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

use bald_elf::{R_AARCH64_CALL26, R_AARCH64_JUMP26, SHF_EXECINSTR};
use bald_elf_arm::branch::thunk_target;
use bald_input_types::{FileRef, GlobalId, SymbolId, SymbolValue};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{DynInfo, Layout, Veneer};
use bald_reloc_scan_ppc64::calls::{thunk_slots, thunk_slots_bound};
use bald_veneer_bins::{Call, call_chunks};
use bald_veneer_routes::{VeneerRoutes, distinct_keys, first_use_targets};
use rayon::prelude::*;
use rustc_hash::FxHashMap;

const VENEER_SIZE: u64 = 16;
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
    file_globals: &'view [&'link mut [GlobalId]],
    dynamic: &'view DynInfo,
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

#[inline]
fn in_range(site: u64, target: u64, range: i64) -> bool {
    let distance = target as i128 - site as i128;
    distance >= -(range as i128) && distance < range as i128
}

/// Pass each of file `file_idx`'s branches to `push` in relocation order,
/// the order that associates a call with its pessimistic plan after layout
/// changes its address. Neither planning nor routing stores every branch:
/// Chrome has nine million, and keeping them cost 200 MB of writes per pass.
fn file_calls(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    file_idx: usize,
    mut push: impl FnMut(Call),
) -> anyhow::Result<()> {
    let obj = &files[file_idx];
    let calls = &mut push;
    {
        {
            let placements = &layout.placements[file_idx];
            let values = &layout.values[file_idx];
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
                        let sym = SymbolId::from_u32(rela.sym()).index();
                        let Some(value) = values.get(sym).and_then(|value| value.get()) else {
                            continue;
                        };
                        if let Some(callee) = ppc32.callee(file_idx, obj, rela, sym, value) {
                            calls(Call {
                                index: 0,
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
                            calls(Call {
                                index: 0,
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
                    let sym = SymbolId::from_u32(rela.sym()).index();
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
                    calls(Call {
                        index: 0,
                        out_sec,
                        site: sec_addr + rela.r_offset,
                        target,
                    });
                }
            }
        }
    }
    Ok(())
}

/// The planned group of an out-of-range call routed through group
/// `planned` (one-based), checked against the plan.
fn route_group(plan: &Plan, planned: u32, call: &Call) -> anyhow::Result<usize> {
    let group = (planned as usize)
        .checked_sub(1)
        .filter(|&group| group < plan.groups.len())
        .ok_or_else(|| {
            bald_error::internal(format!(
                "aarch64 branch at {:#x} became out of range after its batch was finalized",
                call.site,
            ))
        })?;
    let island = plan.groups[group];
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
    Ok(group)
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
    /// Bytes per thunk slot: `VENEER_SIZE`, or ppc32's longer thunks.
    stride: u64,
    /// ppc64, whose r2-saving thunks take two slots when their `b` cannot
    /// reach (`bald_reloc_scan_ppc64::calls::thunk_slots`).
    ppc64: bool,
}

impl Islands {
    /// Each of a group's thunks' offsets from the group at `base`, in slot
    /// order, and the slots they take.
    fn slot_offsets(&self, base: u64, targets: &[u64]) -> (Vec<u64>, usize) {
        let mut slots = 0u64;
        let offsets = targets
            .iter()
            .map(|&target| {
                let offset = slots * self.stride;
                slots += if self.ppc64 {
                    thunk_slots(base + offset, target)
                } else {
                    1
                };
                offset
            })
            .collect();
        (offsets, slots as usize)
    }

    /// Open each thunk group before the input section at its boundary, found
    /// by binary search rather than by walking every placement.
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
    /// Index of each file's first branch, then the total; routing checks
    /// that every file still has as many.
    bases: Vec<usize>,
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
    let near_limit = if skip_near {
        (range as u64) - ((range as u64) >> NEAR_SLACK_SHIFT)
    } else {
        0
    };
    // Only far calls can be thunked; Chrome keeps two million of nine. Each
    // file's are tagged with their index within the file for now.
    let walked = (0..files.len())
        .into_par_iter()
        .map(|file_idx| -> anyhow::Result<(usize, Vec<Call>, bool)> {
            let (mut count, mut far, mut out_of_range) = (0usize, Vec::new(), false);
            file_calls(files, layout, file_idx, |mut call| {
                out_of_range |= !in_range(call.site, call.target, range);
                if call.target.abs_diff(call.site) >= near_limit {
                    call.index = count as u32;
                    far.push(call);
                }
                count += 1;
            })?;
            Ok((count, far, out_of_range))
        })
        .collect::<anyhow::Result<Vec<_>>>()?;
    if !walked.iter().any(|&(_, _, out_of_range)| out_of_range) {
        return Ok(None);
    }
    let mut bases = Vec::with_capacity(files.len() + 1);
    let mut total = 0usize;
    for (count, _, _) in &walked {
        bases.push(total);
        total += count;
    }
    bases.push(total);
    if u32::try_from(total).is_err() {
        return Err(bald_error::unsupported(
            "more than 4 billion aarch64 branch relocations",
        ));
    }
    let by_file: Vec<Vec<Call>> = walked
        .into_par_iter()
        .zip(&bases)
        .map(|((_, mut far, _), &base)| {
            for call in &mut far {
                call.index += base as u32;
            }
            far
        })
        .collect();
    let stride = match layout.ppc32 {
        Some(_) => bald_elf_ppc32::THUNK_SIZE,
        None => VENEER_SIZE,
    };
    let allocated = bald_veneer_ranges::AllocatedRanges::new(layout.outsecs);
    // Output sections holding calls, in section order. Each has few groups
    // (Chrome: five across nine million calls), so every group selects its
    // batch with one parallel pass instead of sorting all calls by site.
    let mut outputs: Vec<OutputSectionId> = by_file
        .par_iter()
        .flat_map_iter(|calls| calls.iter())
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
    let bins = bald_veneer_bins::Bins::new(&by_file, &outputs, layout.outsecs);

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
                let needed_calls: Vec<&bald_veneer_bins::Binned> = bins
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

                let keys = distinct_keys(&needed_calls, |call| call.target);
                let count = match layout.ppc64 {
                    Some(_) => {
                        let group = osec.addr
                            + group_position
                            + preceding_shift(&section, group_position, stride);
                        keys.iter()
                            .map(|&key| thunk_slots_bound(group, key))
                            .sum::<u64>() as usize
                    }
                    None => keys.len(),
                };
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
        islands: Islands {
            sections,
            stride,
            ppc64: layout.ppc64.is_some(),
        },
        bases,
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

/// Each planned group's out-of-range (site, target) branches from one chunk.
type Buckets = Vec<Vec<(u64, u64)>>;

/// Scan a concrete layout and retain only branches that are actually out of
/// range. Each one uses the forward group chosen during pessimistic planning.
/// `None` means a branch the plan skipped as near went out of range.
pub fn route(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
    plan: &Plan,
    islands: &Islands,
) -> anyhow::Result<Option<Route>> {
    let bases = &plan.bases;
    let total = bases.last().copied().unwrap_or(0);
    if bases.len() != files.len() + 1 || total != plan.routes.len() {
        return Err(bald_error::internal(
            "aarch64 thunk plan lost its branch relocation counts",
        ));
    }
    // Chunks bucket their branches by planned group, so each group's
    // branches stay in relocation order without sorting them all. Calls are
    // checked as they are walked rather than collected first.
    let size = total.div_ceil(rayon::current_num_threads()).max(1 << 14);
    let parts = call_chunks(bases, size)
        .into_par_iter()
        .map(|chunk| -> anyhow::Result<Option<Buckets>> {
            let mut buckets = vec![Vec::new(); plan.groups.len()];
            let mut failure: Option<anyhow::Result<()>> = None;
            for file_idx in chunk {
                let mut next = bases[file_idx];
                let end = bases[file_idx + 1];
                file_calls(files, layout, file_idx, |call| {
                    let index = next;
                    next += 1;
                    if failure.is_some() || in_range(call.site, call.target, range) {
                        return;
                    }
                    let Some(&planned) = plan.routes[..end].get(index) else {
                        return;
                    };
                    if planned == 0 && plan.skipped_near {
                        failure = Some(Ok(()));
                        return;
                    }
                    match route_group(plan, planned, &call) {
                        Ok(group) => buckets[group].push((call.site, call.target)),
                        Err(error) => failure = Some(Err(error)),
                    }
                })?;
                match failure {
                    Some(Ok(())) => return Ok(None),
                    Some(Err(error)) => return Err(error),
                    None => {}
                }
                if next != end {
                    return Err(bald_error::internal(
                        "aarch64 branch relocation order changed during thunk layout",
                    ));
                }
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
        counts[group.island.section][group.island.group] = if islands.ppc64 {
            let base = islands.group_addr(layout.outsecs, group.island)?;
            islands.slot_offsets(base, &group.targets).1
        } else {
            group.targets.len()
        };
    }
    Ok(Some(Route { counts, groups }))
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
    let base = islands.group_addr(outsecs, group.island)?;
    let (offsets, used) = islands.slot_offsets(base, &group.targets);
    if used > capacity {
        return Err(bald_error::internal(format!(
            "aarch64 thunk group reserved {capacity} entries but needs more"
        )));
    }
    let slots: FxHashMap<u64, u64> = (group.targets.iter().copied())
        .zip(offsets.iter().map(|offset| base + offset))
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
