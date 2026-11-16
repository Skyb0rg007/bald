//! Collapse relocated unconditional branch chains without moving instructions.
mod retained;

use anyhow::Result;
use bald_elf_types::{Arch, SHF_WRITE, STT_SECTION};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SectionRelocationId};
use bald_output_apply_types::RelocationLayout;
use bald_reloc_records::Relocations;
use bald_resolve_types::Resolution;
use bald_veneer_routes::VeneerRoutes;
use rayon::prelude::*;
use rustc_hash::FxHashMap;

// A tiny object often contributes just one tail jump. Keep that edge inline
// instead of allocating a separate vector for every such input file.
#[derive(Default)]
enum FileEdges {
    #[default]
    Empty,
    One((u64, u64)),
    Many(Vec<(u64, u64)>),
}

impl FileEdges {
    fn push(&mut self, edge: (u64, u64)) {
        match self {
            Self::Empty => *self = Self::One(edge),
            Self::One(first) => {
                // Match Vec's ordinary first capacity so multi-edge inputs do
                // not pay an extra growth allocation when adding a third edge.
                let mut edges = Vec::with_capacity(4);
                edges.extend([*first, edge]);
                *self = Self::Many(edges);
            }
            Self::Many(edges) => edges.push(edge),
        }
    }
}

/// Edges use final virtual addresses, including PLT routing. Consequently an
/// interposable reference cannot accidentally match its local implementation.
/// Only immutable executable bytes with an explicit jump relocation are edges;
/// data references, unrelocated bytes, calls, and writable code are not decoded.
fn collect(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &RelocationLayout<'_, '_>,
    sites: &[Vec<SectionRelocationId>],
) -> Result<VeneerRoutes> {
    // x86-64 relocates the displacement after the one-byte `jmp` opcode.
    let (lead, bias) = if layout.arch == Arch::X86_64 { (1, 4) } else { (0, 0) };
    let per_file: Vec<Result<FileEdges>> = sites
        .par_iter()
        .enumerate()
        .map(|(fi, sites)| {
            let file = &files[fi];
            let mut edges = FileEdges::default();
            let mut section: Option<(usize, &Relocations<'_>, Option<u64>)> = None;
            for site in sites {
                let si = site.section().index();
                if section.is_none_or(|(current, ..)| current != si) {
                    let placement = &layout.placements[fi][si];
                    let base = placement
                        .out_sec
                        .output_section()
                        .map(|output| &layout.outsecs[output])
                        .filter(|output| output.flags & SHF_WRITE == 0)
                        .map(|output| output.addr + placement.offset);
                    section = Some((si, file.relas_for(si)?, base));
                }
                let Some((_, relas, Some(base))) = section else {
                    continue;
                };
                let rela = &relas.at(site.relocation().index());
                // Consult relaxation deletions only for an actual jump.
                if layout
                    .deletions
                    .section(InputSectionId::from_usize_unchecked(fi, si))
                    .is_some_and(|d| d.erased(rela.r_offset))
                {
                    continue;
                }
                let Some((target, addend)) =
                    resolved_target(files, resolution, layout, fi, rela.sym() as usize, rela.r_addend)
                else {
                    continue;
                };
                edges.push((base + rela.r_offset - lead, target.wrapping_add_signed(addend).wrapping_add(bias)));
            }
            Ok(edges)
        })
        .collect();
    // Concatenated in input order: overlapping contributions retain the
    // original last-definition behavior, independent of worker scheduling.
    let parts = per_file
        .into_iter()
        .filter_map(|file| match file {
            Ok(FileEdges::Empty) => None,
            Ok(FileEdges::One(edge)) => Some(Ok(vec![edge])),
            Ok(FileEdges::Many(edges)) => Some(Ok(edges)),
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<Vec<_>>>()?;
    Ok(resolve_chains(VeneerRoutes::from_parts(&parts)))
}

/// Each edge's final destination, dropping edges in or into cycles. Real
/// jump chains are a few links long, so every edge walks its own chain in
/// parallel; should any exceed the bound (or loop), the whole graph is
/// collapsed serially instead. Chrome has about a million edges.
fn resolve_chains(edges: VeneerRoutes) -> VeneerRoutes {
    const STEPS: usize = 64;
    let overflow = std::sync::atomic::AtomicBool::new(false);
    let resolved = edges.filter_map(|_, mut target| {
        for _ in 0..STEPS {
            match edges.get(target) {
                Some(next) => target = next,
                None => return Some(target),
            }
        }
        overflow.store(true, std::sync::atomic::Ordering::Relaxed);
        None
    });
    if !overflow.into_inner() {
        return resolved;
    }
    let collapsed = collapse(edges.iter().collect());
    let pairs: Vec<(u64, u64)> = collapsed.into_iter().collect();
    VeneerRoutes::from_pairs(&pairs)
}

pub fn optimize<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution,
    layout: &mut bald_layout_types::Layout<'link>,
    enabled: bool,
) -> Result<()> {
    if enabled {
        let sites = std::mem::take(&mut layout.relocations.jump_sites);
        layout.relocations.branch_routes =
            collect(files, resolution, &RelocationLayout::from_layout(layout, files), &sites)?;
    }
    retained::rewrite(files, resolution, layout)
}

pub fn resolved_target(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &RelocationLayout<'_, '_>,
    fi: usize,
    sym: usize,
    mut addend: i64,
) -> Option<(u64, i64)> {
    let file = &files[fi];
    let mut target = layout.values[fi].get(sym)?.get(layout.symbol_flags[fi][sym])?;
    if layout.arch == Arch::X86_64
        && file.symbols[sym].sym_type() == STT_SECTION
        && let Some(section) = file.sym_real_section(sym)
    {
        addend = layout.deletions.remap_addend(
            InputSectionId::from_usize_unchecked(fi, section.index()),
            file.symbols[sym].st_value,
            addend,
            4,
        );
    }
    if let Some(dynamic) = layout.dynamic.as_ref().filter(|d| d.shared) {
        let id = InputSymbolId::from_usize_unchecked(fi, sym);
        if let Some(global) = bald_reloc::interposable_gidx(file, resolution, dynamic.preemptible, id)
            && let Some(plt) = dynamic.plt_addr(layout.outsecs, global)
        {
            target = plt;
        }
    } else if let Some(global) = sym.checked_sub(file.first_global).and_then(|at| resolution.file_globals[fi].get(at))
        && matches!(resolution.globals[global.index()].def, bald_resolve_types::Definition::Dynamic { .. })
    {
        // An executable's import is reached through its PLT entry; without
        // one it has no address to branch to.
        target = layout.dynamic.as_ref()?.plt_addr(layout.outsecs, *global)?;
    }
    Some((target, addend))
}

/// Linear graph walk with path compression. Cycles and paths entering cycles
/// are retained, with no arbitrary chain-length cap and no recursive stack.
fn collapse(mut edges: FxHashMap<u64, u64>) -> FxHashMap<u64, u64> {
    // Dense state avoids a second address-keyed table and a per-path hash set.
    // A visiting node belongs to this walk: every completed path is resolved
    // before the next root starts, including paths that lead into cycles.
    #[derive(Clone, Copy)]
    enum State {
        Unseen,
        Visiting,
        Done(Option<u64>),
    }
    let targets: Vec<_> = edges
        .values_mut()
        .enumerate()
        .map(|(index, target)| {
            let address = *target;
            *target = index as u64;
            address
        })
        .collect();
    let mut states = vec![State::Unseen; targets.len()];
    let mut path = Vec::new();
    for start in 0..targets.len() {
        if matches!(states[start], State::Done(_)) {
            continue;
        }
        path.clear();
        let mut cursor = start;
        let destination = loop {
            match states[cursor] {
                State::Done(done) => break done,
                State::Visiting => break None,
                State::Unseen => {}
            }
            states[cursor] = State::Visiting;
            path.push(cursor);
            let target = targets[cursor];
            let Some(&next) = edges.get(&target) else {
                break Some(target);
            };
            cursor = next as usize;
        };
        for &node in &path {
            states[node] = State::Done(destination);
        }
    }
    edges.retain(|_, index| match states[*index as usize] {
        State::Done(Some(destination)) => {
            *index = destination;
            true
        }
        State::Unseen | State::Visiting | State::Done(_) => false,
    });
    edges
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn all_four_node_graphs_match_bounded_walk() {
        // Each node can be absent or point to any node or the terminal 4.
        // This covers merges, self loops, cycles, and tails entering cycles.
        for mut code in 0..6usize.pow(4) {
            let mut edges = FxHashMap::default();
            for from in 0..4 {
                let target = code % 6;
                code /= 6;
                if target < 5 {
                    edges.insert(from, target as u64);
                }
            }
            let mut expected = FxHashMap::default();
            for &start in edges.keys() {
                let mut cursor = start;
                for _ in 0..=edges.len() {
                    match edges.get(&cursor) {
                        Some(&next) => cursor = next,
                        None => {
                            expected.insert(start, cursor);
                            break;
                        }
                    }
                }
            }
            assert_eq!(collapse(edges), expected);
        }
    }

    #[test]
    fn parallel_resolution_matches_collapse() {
        // Merging short chains resolve in parallel; then a cycle, a tail into
        // it and a chain past the parallel bound take the serial collapse.
        let mut pairs: Vec<(u64, u64)> =
            (0..50_000u64).map(|i| (i * 8, if i % 3 == 0 { i * 8 + 8 } else { i * 8 + 4 })).collect();
        let check = |pairs: &[(u64, u64)]| {
            let resolved = resolve_chains(VeneerRoutes::from_pairs(pairs));
            let expected = collapse(pairs.iter().copied().collect());
            assert_eq!(resolved.len(), expected.len());
            assert!(expected.iter().all(|(&site, &to)| resolved.get(site) == Some(to)));
        };
        check(&pairs);
        pairs.extend([(900_000, 900_008), (900_008, 900_000), (900_016, 900_000)]);
        pairs.extend((0..100u64).map(|i| (1_000_000 + i * 8, 1_000_008 + i * 8)));
        check(&pairs);
    }

    #[test]
    fn long_chains_and_cycles() {
        let mut edges: FxHashMap<_, _> = (0..100_000).map(|i| (i, i + 1)).collect();
        edges.extend([(200_000, 200_001), (200_001, 200_000), (200_002, 200_000)]);
        let result = collapse(edges);
        assert_eq!(result.len(), 100_000);
        assert!(result.values().all(|&value| value == 100_000));
    }
}
