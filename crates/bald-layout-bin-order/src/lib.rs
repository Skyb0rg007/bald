//! Profile-guided and explicit input-section ordering.

pub mod cgsort;

use anyhow::Result;
use bald_binary_read::{FixedRecord, FixedRecordTable};
use rustc_hash::FxHashMap;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_call_graph_types::NamedCallGraphEdge;
use bald_elf::{SHT_LLVM_CALL_GRAPH_PROFILE, SHT_REL};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{Deletions, Placement};

/// Move the sections in `wanted` to the front of their output sections, in
/// the order given, leaving everything else where it was. Both
/// `--symbol-ordering-file` and the call-graph sort end here: they differ
/// only in how the list is arrived at.
pub fn place_first(
    wanted: &[InputSectionId],
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&mut [Placement]],
    outsecs: &mut [OutputSection],
) {
    let mut rank: FxHashMap<InputSectionId, usize> = FxHashMap::default();
    let mut touched: Vec<OutputSectionId> = Vec::new();
    for (i, &section) in wanted.iter().enumerate() {
        let p = &placements[section.file().index()][section.section().index()];
        let Some(output_section) = p.out_sec.output_section() else {
            continue;
        };
        rank.insert(section, i);
        if !touched.contains(&output_section) {
            touched.push(output_section);
        }
    }
    if touched.is_empty() {
        return;
    }
    // Every contribution to those sections, in the order they have now: one
    // pass over the placements, taken only for a link that asked for this.
    let mut members: FxHashMap<OutputSectionId, Vec<(u64, InputSectionId)>> =
        touched.iter().map(|&s| (s, Vec::new())).collect();
    for (fi, file) in placements.iter().enumerate() {
        for (shndx, p) in file.iter().enumerate() {
            if let Some(output_section) = p.out_sec.output_section()
                && let Some(list) = members.get_mut(&output_section)
            {
                list.push((p.offset, InputSectionId::from_usize_unchecked(fi, shndx)));
            }
        }
    }
    for out_idx in touched {
        let mut list = members.remove(&out_idx).unwrap();
        // Named sections first in the requested order, then everything else
        // exactly as it was.
        list.sort_by_key(|&(off, section)| {
            let requested = rank.get(&section).copied();
            (
                requested.is_none(),
                requested.unwrap_or_default(),
                off,
                section,
            )
        });
        let mut size = 0u64;
        for &(_, section) in &list {
            let file = section.file();
            let input = section.section();
            let (sec_size, a) = files[file.index()].section_geometry(input.index());
            let sec_size = sec_size - deletions.total(InputSectionId::new(file, input));
            size = align_up(size, a);
            placements[file.index()][input.index()].offset = size;
            size += sec_size;
        }
        outsecs[out_idx.index()].size = size;
    }
}

#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CallGraphEdge {
    pub from: InputSectionId,
    pub to: InputSectionId,
    pub weight: u64,
}

const _: [(); std::mem::size_of::<(InputSectionId, InputSectionId, u64)>()] =
    [(); std::mem::size_of::<CallGraphEdge>()];

/// The call graph over input SECTIONS, aggregated from every source the link
/// was given.
///
/// The profile section holds one 8-byte call count per entry and names the
/// caller and callee through a pair of relocations against it — an encoding
/// that costs the compiler no symbol table of its own and costs the linker
/// nothing to read, since the relocation already says which symbol it means.
pub fn collect_call_graph(
    files: &[FileRef],
    resolution: &bald_resolve_types::Resolution,
    profile_sort: bool,
    text_edges: &[NamedCallGraphEdge],
    placements: &[&mut [Placement]],
) -> Vec<CallGraphEdge> {
    // A symbol's defining section, following the resolution for globals: a
    // profile records the call as the compiler saw it, and the definition
    // that won may be in another object entirely.
    let section_of_sym = |file: usize, sym: usize| -> Option<InputSectionId> {
        let obj = &files[file];
        let sym_ref = if sym >= obj.first_global {
            let slot = sym - obj.first_global;
            let gidx = *resolution.file_globals.get(file)?.get(slot)?;
            match resolution.globals.get(gidx.index())?.def {
                bald_resolve_types::Definition::Section(r) => r,
                _ => return None,
            }
        } else {
            InputSymbolId::from_usize_unchecked(file, sym)
        };
        let shndx = files[sym_ref.file.index()].sym_real_shndx(sym_ref.sym.index())?;
        Some(InputSectionId::new(
            sym_ref.file,
            SectionId::from_u32(shndx),
        ))
    };
    let live = |sec: InputSectionId| -> bool {
        placements
            .get(sec.file().index())
            .and_then(|f| f.get(sec.section().index()))
            .is_some_and(|p| p.out_sec.output_section().is_some())
    };
    let mut edges: FxHashMap<(InputSectionId, InputSectionId), u64> = FxHashMap::default();
    let mut add = |from: InputSectionId, to: InputSectionId, weight: u64| {
        if from == to || weight == 0 || !live(from) || !live(to) {
            return;
        }
        *edges.entry((from, to)).or_insert(0) += weight;
    };

    if profile_sort {
        for (fi, obj) in files.iter().enumerate() {
            if !obj.has_cg_profile {
                continue;
            }
            for (idx, shdr) in obj.sections.iter().enumerate() {
                if shdr.sh_type != SHT_LLVM_CALL_GRAPH_PROFILE {
                    continue;
                }
                let Ok(counts) = obj.section_bytes(idx) else {
                    continue;
                };
                // The relocations that name the symbols: two per entry, at
                // the entry's own offset, caller first.
                let Some(rel) = obj
                    .sections
                    .iter()
                    .find(|r| r.sh_type == SHT_REL && r.sh_info as usize == idx)
                else {
                    continue;
                };
                let Ok(raw) = obj.section_bytes(
                    obj.sections
                        .iter()
                        .position(|s| std::ptr::eq(s, rel))
                        .unwrap_or(idx),
                ) else {
                    continue;
                };
                // A trailing partial record was historically ignored. Retain
                // that tolerance while tying each decoded pair to complete,
                // checked 16-byte relocation records.
                let entry_count = raw.len() / 16;
                let Some(records) = FixedRecordTable::<16>::new(raw, 0, entry_count) else {
                    continue;
                };
                let mut records = records.iter();
                while let (Some(caller), Some(callee)) = (records.next(), records.next()) {
                    let offset = caller.u64_le::<0>();
                    let from_sym = (caller.u64_le::<8>() >> 32) as u32;
                    let to_sym = (callee.u64_le::<8>() >> 32) as u32;
                    let at = offset as usize;
                    let Some(weight) = FixedRecord::<8>::at(counts, at) else {
                        continue;
                    };
                    let (Some(from), Some(to)) = (
                        section_of_sym(fi, from_sym as usize),
                        section_of_sym(fi, to_sym as usize),
                    ) else {
                        continue;
                    };
                    add(from, to, weight.u64_le::<0>());
                }
            }
        }
    }
    // The text form, which a build without instrumented objects can write by
    // hand or generate from a profile.
    for edge in text_edges {
        let lookup = |name: &str| -> Option<InputSectionId> {
            match resolution.lookup(name.as_bytes())?.def {
                bald_resolve_types::Definition::Section(r) => {
                    let shndx = files[r.file.index()].sym_real_shndx(r.sym.index())?;
                    Some(InputSectionId::new(r.file, SectionId::from_u32(shndx)))
                }
                _ => None,
            }
        };
        if let (Some(from), Some(to)) = (lookup(&edge.caller), lookup(&edge.callee)) {
            add(from, to, edge.weight);
        }
    }
    // Deterministic order in, deterministic order out: the clustering reads
    // the edges in sequence and its merges depend on it.
    let mut out: Vec<CallGraphEdge> = edges
        .into_iter()
        .map(|((from, to), weight)| CallGraphEdge { from, to, weight })
        .collect();
    out.sort_unstable_by(|a, b| {
        b.weight
            .cmp(&a.weight)
            .then(a.from.cmp(&b.from))
            .then(a.to.cmp(&b.to))
    });
    out
}

/// `--print-symbol-order`: the symbols defined in each ordered section, in
/// the order the clustering produced — which is exactly the file
/// `--symbol-ordering-file` reads, so a build can measure once and reuse the
/// answer.
pub fn write_symbol_order(
    path: &std::path::Path,
    output_transaction: &bald_output_io::OutputTransaction,
    order: &[InputSectionId],
    files: &[FileRef],
    resolution: &bald_resolve_types::Resolution,
) -> Result<()> {
    use std::io::Write as _;
    let mut by_section: FxHashMap<InputSectionId, Vec<&[u8]>> = FxHashMap::default();
    for global in &resolution.globals {
        if let bald_resolve_types::Definition::Section(r) = global.def
            && let Some(shndx) = files[r.file.index()].sym_real_shndx(r.sym.index())
        {
            by_section
                .entry(InputSectionId::new(r.file, SectionId::from_u32(shndx)))
                .or_default()
                .push(global.name);
        }
    }
    let mut out = std::io::BufWriter::new(
        bald_output_io::create_artifact(path, output_transaction).map_err(|e| {
            anyhow::anyhow!("cannot write --print-symbol-order {}: {e}", path.display())
        })?,
    );
    for sec in order {
        let Some(names) = by_section.get(sec) else {
            continue;
        };
        for name in names {
            writeln!(out, "{}", String::from_utf8_lossy(name))?;
        }
    }
    out.flush()?;
    Ok(())
}
