//! aarch64 range-extension thunks (veneers).
//!
//! A CALL26/JUMP26 branch reaches only ±128 MB. When a call's target lands
//! farther, the linker inserts a *veneer* — a short `adrp x16, target; add
//! x16, x16, #:lo12:target; br x16` stub within branch range of the call —
//! and redirects the branch to it. The stub itself reaches anywhere in
//! ±4 GB, so one hop suffices.
//!
//! Thunks are grouped into *islands* distributed through `.text`, spaced at
//! most a branch range apart, so every call site has one within reach. An
//! island is a gap opened at an input-section boundary (never inside a
//! function — nothing falls through a section boundary, so the embedded
//! stubs are only ever reached by the branches redirected to them, exactly
//! as mold and lld place them).
//!
//! Island sizes feed back into the addresses they depend on, so the layout
//! is recomputed until the veneer set stabilizes. Growth is monotonic, so it
//! converges. If a single input section is itself larger than the branch
//! range no boundary lies within reach of its interior branches; that is
//! diagnosed rather than mislinked (it cannot arise from real code — no
//! function is 128 MB).

use std::collections::BTreeMap;

use bald_elf::{R_AARCH64_CALL26, R_AARCH64_JUMP26, SHF_EXECINSTR};
use bald_input_types::{FileRef, SymbolValue};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement, Veneer};
use rustc_hash::FxHashMap;

pub const VENEER_SIZE: u64 = 16;

/// The main executable output section (`.text`) — where islands are placed.
pub fn text_sec(outsecs: &[OutputSection]) -> Option<OutputSectionId> {
    outsecs
        .iter()
        .position(|s| s.name.as_ref() == b".text" && s.flags & SHF_EXECINSTR != 0)
        .map(OutputSectionId::from_usize_unchecked)
}

/// An out-of-range branch: the site (address of the branch instruction) and
/// the ultimate target it wants to reach.
pub struct OutOfRange {
    pub site: u64,
    pub target: u64,
}

#[derive(Clone, Copy)]
pub struct VeneerLayout<'view, 'link> {
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub values: &'view [&'link [SymbolValue]],
}

/// Find every CALL26/JUMP26 whose resolved target is beyond `range` of the
/// branch instruction. Reads the already-assigned addresses in `layout`.
pub fn scan(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
) -> anyhow::Result<Vec<OutOfRange>> {
    let mut oor = Vec::new();
    for (file_idx, obj) in files.iter().enumerate() {
        let placements = &layout.placements[file_idx];
        let values = &layout.values[file_idx];
        for (shndx, placement) in placements.iter().enumerate() {
            if placement.out_sec == DROPPED
                || placement.out_sec == MERGE_SEC
                || placement.out_sec == EH_FRAME_SEC
            {
                continue;
            }
            let osec = &layout.outsecs[placement.out_sec.output_index()];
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
                let site = sec_addr + rela.r_offset;
                let target = (value as i64 + rela.r_addend) as u64;
                let d = target as i64 - site as i64;
                if d < -range || d >= range {
                    oor.push(OutOfRange { site, target });
                }
            }
        }
    }
    Ok(oor)
}

/// Candidate island positions: every `.text` input-section boundary, in
/// island-free coordinates. Islands may only open at a boundary (never inside
/// a function). Keeping them all means each island holds only the few veneers
/// for branches nearest it, so island sizes stay small and stable — which is
/// what lets the fixpoint converge.
pub fn candidates(
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
    text: OutputSectionId,
) -> Vec<u64> {
    let mut bounds: Vec<u64> = Vec::new();
    for placements in placements {
        for p in placements.iter() {
            if p.out_sec.output_section() == Some(text) {
                bounds.push(p.offset);
            }
        }
    }
    bounds.push(outsecs[text.index()].size); // end-of-text boundary
    bounds.sort_unstable();
    bounds.dedup();
    bounds
}

/// The injectable island set for one layout pass: the `.text` section and the
/// per-candidate veneer counts (parallel to `positions`).
pub struct Islands<'a> {
    pub text: OutputSectionId,
    pub positions: &'a [u64],
    pub counts: &'a [usize],
}

impl Islands<'_> {
    /// Open a gap of `count * 16` bytes at each candidate boundary by shifting
    /// the `.text` placements past it and growing the section. Offsets are
    /// island-free, so a placement moves by every island at or before it.
    pub fn apply(&self, bin: &mut Bin) {
        let mut total = 0u64;
        for &c in self.counts {
            total += c as u64 * VENEER_SIZE;
        }
        for placements in &mut bin.placements {
            for p in placements.iter_mut() {
                if p.out_sec.output_section() != Some(self.text) {
                    continue;
                }
                let mut shift = 0u64;
                for (&pos, &cnt) in self.positions.iter().zip(self.counts) {
                    if pos <= p.offset {
                        shift += cnt as u64 * VENEER_SIZE;
                    }
                }
                p.offset += shift;
            }
        }
        bin.outsecs.secs[self.text.index()].size += total;
    }
}

/// Address of candidate `idx`: its island-free offset plus the sizes of every
/// island strictly before it.
fn candidate_addr(text_addr: u64, positions: &[u64], counts: &[usize], idx: usize) -> u64 {
    let mut shift = 0u64;
    for j in 0..idx {
        if positions[j] < positions[idx] {
            shift += counts[j] as u64 * VENEER_SIZE;
        }
    }
    text_addr + positions[idx] + shift
}

/// Routing result for one iteration: the per-island veneer demand and the
/// individual (site, island, target) routes.
pub struct Route {
    pub counts: Vec<usize>,
    routes: Vec<(u64, usize, u64)>,
}

/// Route every out-of-range branch to the nearest reachable island. Stateless
/// — the loop reconciles rounds by taking the elementwise max of island
/// sizes, so an oscillating nearest-choice still converges (an island only
/// ever grows; a slot it stops using is simply left unwritten).
pub fn route(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    range: i64,
    text: OutputSectionId,
    positions: &[u64],
    counts: &[usize],
) -> anyhow::Result<Route> {
    let text_addr = layout.outsecs[text.index()].addr;
    let addrs: Vec<u64> = (0..positions.len())
        .map(|i| candidate_addr(text_addr, positions, counts, i))
        .collect();
    // Reachability uses the island base only (never its size), so growth never
    // changes who can reach it. Half the range is reserved here for the slot
    // offset within the island; `finalize` checks the exact slot fits.
    let reachable = |i: usize, site: u64| (addrs[i] as i64 - site as i64).abs() < range / 2;
    let mut targets: Vec<BTreeMap<u64, ()>> = vec![BTreeMap::new(); positions.len()];
    let mut routes = Vec::new();
    for OutOfRange { site, target } in scan(files, layout, range)? {
        let i = (0..positions.len())
            .filter(|&i| reachable(i, site))
            .min_by_key(|&i| (addrs[i] as i64 - site as i64).unsigned_abs())
            .ok_or_else(|| {
                anyhow::anyhow!(
                    "aarch64 branch at {site:#x} to {target:#x} is out of range and no thunk \
                     island is reachable — an input section exceeds the {range}-byte branch range"
                )
            })?;
        targets[i].insert(target, ());
        routes.push((site, i, target));
    }
    Ok(Route {
        counts: targets.iter().map(|m| m.len()).collect(),
        routes,
    })
}

/// Once the island sizes match the route, write the veneer stub table and the
/// site→veneer redirect map into the layout. Verifies that every redirected
/// branch actually reaches its stub (the slot offset within an island could,
/// in principle, push a stub past the range the base check reserved for it);
/// a violation is reported rather than silently emitting a broken branch.
pub fn finalize(
    text_addr: u64,
    veneers: &mut Vec<Veneer>,
    veneer_route: &mut FxHashMap<u64, u64>,
    positions: &[u64],
    counts: &[usize],
    route: &Route,
    range: i64,
) -> anyhow::Result<()> {
    // Address with the island sizes the layout was actually built with (which
    // may exceed the routed demand — unused slots are just left as traps).
    let addrs: Vec<u64> = (0..positions.len())
        .map(|i| candidate_addr(text_addr, positions, counts, i))
        .collect();
    // Deterministic slot assignment: distinct targets per island, first-seen
    // order, matching how `route` counted them.
    let mut slots: Vec<BTreeMap<u64, u64>> = vec![BTreeMap::new(); positions.len()];
    for &(_, i, target) in &route.routes {
        let next = addrs[i] + slots[i].len() as u64 * VENEER_SIZE;
        slots[i].entry(target).or_insert(next);
    }
    for m in &slots {
        for (&target, &addr) in m {
            veneers.push(Veneer::new(addr, target));
        }
    }
    for &(site, i, target) in &route.routes {
        let addr = slots[i][&target];
        let d = addr as i64 - site as i64;
        if d < -range || d >= range {
            return Err(bald_error::internal(format!(
                "aarch64 veneer at {addr:#x} is itself out of range of the branch at \
                 {site:#x} (thunk island overfull)"
            )));
        }
        veneer_route.insert(site, addr);
    }
    Ok(())
}
