//! Collapse relocated unconditional branch chains without moving instructions.
mod retained;

use anyhow::Result;
use bald_elf::{Arch, R_AARCH64_JUMP26, R_X86_64_PC32, R_X86_64_PLT32, SHF_EXECINSTR, SHF_WRITE};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SymbolId};
use bald_output_apply_types::RelocationLayout;
use bald_resolve_types::Resolution;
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
pub fn collect(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &RelocationLayout<'_, '_>,
) -> Result<FxHashMap<u64, u64>> {
    // aarch64_be too: its instructions are little-endian.
    if !matches!(layout.arch, Arch::X86_64 | Arch::Aarch64 | Arch::Aarch64Be) {
        return Ok(FxHashMap::default());
    }
    let per_file: Vec<Result<FileEdges>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, file)| {
            let mut edges = FileEdges::default();
            for (si, section) in file.sections.iter().enumerate() {
                if section.sh_flags & (SHF_EXECINSTR | SHF_WRITE) != SHF_EXECINSTR {
                    continue;
                }
                let placement = &layout.placements[fi][si];
                let Some(output) = placement.out_sec.output_section() else {
                    continue;
                };
                if layout.outsecs[output.index()].flags & SHF_WRITE != 0 {
                    continue;
                }
                let base = layout.outsecs[output.index()].addr + placement.offset;
                let bytes = file.section_bytes(si)?;
                for rela in file.relas_for(si)? {
                    let off = rela.r_offset as usize;
                    let start = match layout.arch {
                        Arch::X86_64
                            if matches!(rela.rtype(), R_X86_64_PC32 | R_X86_64_PLT32)
                                && off > 0
                                && bytes.get(off - 1) == Some(&0xe9)
                                && bytes.get(off..off.saturating_add(4)).is_some() =>
                        {
                            off - 1
                        }
                        Arch::Aarch64 | Arch::Aarch64Be
                            if rela.rtype() == R_AARCH64_JUMP26
                                && bytes.get(off..off.saturating_add(4)).is_some_and(|b| {
                                    u32::from_le_bytes(b.try_into().unwrap()) & 0xfc00_0000
                                        == 0x1400_0000
                                }) =>
                        {
                            off
                        }
                        _ => continue,
                    };
                    // Most executable relocations are calls or data references.
                    // Consult relaxation deletions only for an actual jump.
                    if layout
                        .deletions
                        .section(InputSectionId::from_usize_unchecked(fi, si))
                        .is_some_and(|d| d.erased(rela.r_offset))
                    {
                        continue;
                    }
                    let Some((target, addend)) = resolved_target(
                        files,
                        resolution,
                        layout,
                        fi,
                        rela.sym() as usize,
                        rela.r_addend,
                    ) else {
                        continue;
                    };
                    let bias = if layout.arch == Arch::X86_64 { 4 } else { 0 };
                    edges.push((
                        base + start as u64,
                        target.wrapping_add_signed(addend).wrapping_add(bias),
                    ));
                }
            }
            Ok(edges)
        })
        .collect();
    // Fold in input order: overlapping contributions retain the original
    // last-definition behavior, independent of worker scheduling.
    let mut edges = FxHashMap::default();
    for file in per_file {
        match file? {
            FileEdges::Empty => {}
            FileEdges::One((source, target)) => {
                edges.insert(source, target);
            }
            FileEdges::Many(file) => edges.extend(file),
        }
    }
    Ok(collapse(edges))
}

pub fn optimize(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &mut bald_layout_types::Layout,
    enabled: bool,
) -> Result<()> {
    if enabled {
        layout.relocations.branch_routes =
            collect(files, resolution, &RelocationLayout::from_layout(layout))?;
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
    let mut target = layout.values[fi].get(sym)?.get()?;
    if layout.arch == Arch::X86_64
        && file.symbols[sym].sym_type() == bald_elf::STT_SECTION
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
        let id = InputSymbolId::new(
            InputSectionId::from_usize_unchecked(fi, 0).file(),
            SymbolId::from_usize_unchecked(sym),
        );
        if let Some(global) =
            bald_reloc::interposable_gidx(file, resolution, dynamic.preemptible, id)
            && let Some(plt) = dynamic.plt_addr(layout.outsecs, global)
        {
            target = plt;
            if layout.arch.is_aarch64() {
                addend = 0;
            }
        }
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
        _ => false,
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
    fn long_chains_and_cycles() {
        let mut edges: FxHashMap<_, _> = (0..100_000).map(|i| (i, i + 1)).collect();
        edges.extend([(200_000, 200_001), (200_001, 200_000), (200_002, 200_000)]);
        let result = collapse(edges);
        assert_eq!(result.len(), 100_000);
        assert!(result.values().all(|&value| value == 100_000));
    }
}
