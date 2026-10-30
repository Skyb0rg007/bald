//! Profile-guided and explicit input-section ordering.

use anyhow::{Context, Result, ensure};
use bald_binary_read::FixedRecord;
use rustc_hash::FxHashMap;

use bald_arithmetic::align_up_pow2 as align_up;
use bald_call_graph_types::NamedCallGraphEdge;
use bald_elf_types::{SHT_CREL, SHT_LLVM_CALL_GRAPH_PROFILE, SHT_REL, SHT_RELA};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_resolve_types::{Definition, Resolution};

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
    incremental: bool,
) {
    place(
        wanted,
        true,
        files,
        deletions,
        (placements, outsecs),
        incremental,
        false,
    );
}

/// Move the sections in `wanted` behind the rest of their output sections,
/// in the order given (gold's `--section-ordering-file`).
pub fn place_last(
    wanted: &[InputSectionId],
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&mut [Placement]],
    outsecs: &mut [OutputSection],
    incremental: bool,
) {
    place(
        wanted,
        false,
        files,
        deletions,
        (placements, outsecs),
        incremental,
        false,
    );
}

/// Order LLD constructor arrays while retaining numeric priority precedence.
pub fn place_arrays(
    wanted: &[InputSectionId],
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&mut [Placement]],
    outsecs: &mut [OutputSection],
    incremental: bool,
) {
    place(
        wanted,
        true,
        files,
        deletions,
        (placements, outsecs),
        incremental,
        true,
    );
}

fn place(
    wanted: &[InputSectionId],
    first: bool,
    files: &[FileRef],
    deletions: &Deletions,
    (placements, outsecs): (&mut [&mut [Placement]], &mut [OutputSection]),
    incremental: bool,
    arrays: bool,
) {
    let mut rank: FxHashMap<InputSectionId, usize> = FxHashMap::default();
    let mut touched: Vec<OutputSectionId> = Vec::new();
    for (i, &section) in wanted.iter().enumerate() {
        let p = &placements[section.file().index()][section.section().index()];
        let Some(output_section) = p.out_sec.output_section() else {
            continue;
        };
        let name = outsecs[output_section].name.as_ref();
        let array = matches!(
            name,
            b".init_array" | b".fini_array" | b".ctors" | b".dtors"
        );
        if matches!(name, b".init" | b".fini") || array != arrays {
            continue;
        }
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
                requested.is_none() == first,
                requested.unwrap_or_default(),
                off,
                section,
            )
        });
        if arrays {
            list.sort_by_key(|&(_, section)| {
                let file = files[section.file().index()];
                bald_layout_bin_names::init_priority(
                    file.section_name(&file.sections[section.section().index()]),
                    &outsecs[out_idx].name,
                    true,
                )
            });
        }
        let output = &outsecs[out_idx];
        let size = lay_out(
            files,
            deletions,
            placements,
            list.iter().map(|&(_, section)| section),
            incremental.then_some(&output.name[..]),
        );
        outsecs[out_idx].size = size;
    }
}

/// Lay `sections` out back to back in this order, returning the total size.
/// `slots` is the output section's name in an --incremental link: its code
/// sections then advance by their slot, as the first layout gave them, so
/// a later patch's slot tail is still theirs alone.
pub fn lay_out(
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&mut [Placement]],
    sections: impl IntoIterator<Item = InputSectionId>,
    slots: Option<&[u8]>,
) -> u64 {
    let mut size = 0u64;
    for section in sections {
        let file = &files[section.file().index()];
        let (sec_size, a) = file.section_geometry(section.section().index());
        let sec_size = sec_size - deletions.total(section);
        size = align_up(size, a);
        placements[section.file().index()][section.section().index()].offset = size;
        size += match slots {
            Some(name) => {
                let header = &file.sections[section.section().index()];
                slot_advance(header.sh_type, header.sh_flags, name, sec_size)
            }
            None => sec_size,
        };
    }
    size
}

/// How far an --incremental layout advances past a section of `size` bytes
/// in the output section `out_name`: its slot when it gets one.
pub fn slot_advance(sh_type: u32, sh_flags: u64, out_name: &[u8], size: u64) -> u64 {
    if bald_layout_bin_names::incremental_pad_eligible(sh_type, sh_flags, out_name) {
        bald_layout_bin_names::incremental_slot(size)
    } else {
        size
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
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    profile_sort: bool,
    text_edges: &[NamedCallGraphEdge],
    placements: &[&mut [Placement]],
) -> Result<Vec<CallGraphEdge>> {
    // A symbol's defining section, following the resolution for globals: a
    // profile records the call as the compiler saw it, and the definition
    // that won may be in another object entirely.
    let section_of_sym = |file: usize, sym: usize| -> Option<InputSectionId> {
        let obj = &files[file];
        let sym_ref = if sym >= obj.first_global {
            let slot = sym - obj.first_global;
            let gidx = *resolution.file_globals.get(file)?.get(slot)?;
            match resolution.globals.get(gidx.index())?.def {
                Definition::Section(r) => r,
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => return None,
            }
        } else {
            InputSymbolId::from_usize_unchecked(file, sym)
        };
        let shndx = files[sym_ref.file.index()].sym_real_section(sym_ref.sym.index())?;
        Some(InputSectionId::new(sym_ref.file, shndx))
    };
    let output = |sec: InputSectionId| {
        placements
            .get(sec.file().index())
            .and_then(|f| f.get(sec.section().index()))
            .and_then(|p| p.out_sec.output_section())
    };
    // As lld's map: one edge per section pair, in the order first seen, the
    // weights summed. Self-calls and zero weights stay (each algorithm
    // treats them its own way); an edge between output sections cannot be
    // laid out and is dropped, as lld drops it.
    let mut index: FxHashMap<(InputSectionId, InputSectionId), usize> = FxHashMap::default();
    let mut out: Vec<CallGraphEdge> = Vec::new();
    let mut add = |from: InputSectionId, to: InputSectionId, weight: u64| {
        let Some(section) = output(from) else {
            return;
        };
        if output(to) != Some(section) {
            return;
        }
        let at = *index.entry((from, to)).or_insert_with(|| {
            out.push(CallGraphEdge {
                from,
                to,
                weight: 0,
            });
            out.len() - 1
        });
        out[at].weight = out[at].weight.saturating_add(weight);
    };

    // The text form first, as lld reads it: a build without instrumented
    // objects can write it by hand or generate it from a profile.
    for edge in text_edges {
        let lookup = |name: &[u8]| -> Option<InputSectionId> {
            match resolution.lookup(name)?.def {
                Definition::Section(r) => {
                    let shndx = files[r.file.index()].sym_real_section(r.sym.index())?;
                    Some(InputSectionId::new(r.file, shndx))
                }
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::Absolute { .. }
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::Dynamic { .. }
                | Definition::DiscardedCommon { .. } => None,
            }
        };
        if let (Some(from), Some(to)) = (
            lookup(edge.caller.as_bytes()),
            lookup(edge.callee.as_bytes()),
        ) {
            add(from, to, edge.weight);
        }
    }
    if profile_sort {
        for (fi, obj) in files.iter().enumerate() {
            if !obj.section_features.has_cg_profile() {
                continue;
            }
            for (idx, shdr) in obj.sections.iter().enumerate() {
                if shdr.sh_type != SHT_LLVM_CALL_GRAPH_PROFILE {
                    continue;
                }
                let counts = obj.section_bytes(idx)?;
                ensure!(
                    counts.len().is_multiple_of(8),
                    "{}: truncated call-graph profile weight",
                    obj.name
                );
                let Some((rel_idx, rel)) = obj.sections.iter().enumerate().find(|(_, r)| {
                    matches!(r.sh_type, SHT_REL | SHT_RELA | SHT_CREL) && r.sh_info as usize == idx
                }) else {
                    if !counts.is_empty() {
                        diagnostics.warn(format_args!(
                            "{}: call-graph profile has no relocation section",
                            obj.name
                        ));
                    }
                    continue;
                };
                // ELF32 objects are normalized to ELF64 RELA by the input
                // reader. Native ELF64 profiles normally use REL, even when
                // the target's code relocations use RELA.
                let decoded = if rel.sh_type == SHT_CREL {
                    Some(obj.relas_for(idx)?)
                } else {
                    None
                };
                let raw = if decoded.is_none() {
                    obj.section_bytes(rel_idx)?
                } else {
                    &[]
                };
                let stride = if rel.sh_type == SHT_REL { 16 } else { 24 };
                let count_matches = match decoded {
                    Some(rows) => {
                        rows.len().is_multiple_of(2) && rows.len() / 2 == counts.len() / 8
                    }
                    None => {
                        raw.len().is_multiple_of(2 * stride)
                            && raw.len() / (2 * stride) == counts.len() / 8
                    }
                };
                ensure!(
                    count_matches,
                    "{}: call-graph profile relocation count does not match weights",
                    obj.name
                );
                for (index, count) in counts.as_chunks::<8>().0.iter().enumerate() {
                    let (from_sym, to_sym) = if let Some(rows) = decoded {
                        (
                            rows.at(index * 2).sym() as usize,
                            rows.at(index * 2 + 1).sym() as usize,
                        )
                    } else {
                        let pair = &raw[index * 2 * stride..(index + 1) * 2 * stride];
                        let caller = FixedRecord::<16>::at(pair, 0)
                            .context("call-graph caller relocation")?;
                        let callee = FixedRecord::<16>::at(pair, stride)
                            .context("call-graph callee relocation")?;
                        (
                            (caller.u64_le::<8>() >> 32) as usize,
                            (callee.u64_le::<8>() >> 32) as usize,
                        )
                    };
                    ensure!(
                        from_sym < obj.symbols.len() && to_sym < obj.symbols.len(),
                        "{}: call-graph profile symbol index out of range",
                        obj.name
                    );
                    let weight = u64::from_le_bytes(*count);
                    let (Some(from), Some(to)) =
                        (section_of_sym(fi, from_sym), section_of_sym(fi, to_sym))
                    else {
                        continue;
                    };
                    add(from, to, weight);
                }
            }
        }
    }
    // Deterministic order in, deterministic order out: the clustering reads
    // the edges in sequence, numbers the sections as it meets them, and
    // breaks ties by those numbers, as lld does.
    Ok(out)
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
    resolution: &Resolution,
) -> Result<()> {
    use std::io::Write as _;
    let mut by_section: FxHashMap<InputSectionId, Vec<&[u8]>> = FxHashMap::default();
    let _ = resolution;
    let ordered: rustc_hash::FxHashSet<_> = order.iter().copied().collect();
    for (file_index, file) in files.iter().enumerate() {
        for (symbol_index, symbol) in file.symbols.iter().enumerate().skip(1) {
            if symbol.st_name != 0
                && let Some(section) = file.sym_real_section(symbol_index)
            {
                let key = InputSectionId::from_usize_unchecked(file_index, section.index());
                if ordered.contains(&key) {
                    by_section
                        .entry(key)
                        .or_default()
                        .push(file.sym_name(symbol));
                }
            }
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
            out.write_all(name)?;
            out.write_all(b"\n")?;
        }
    }
    out.flush()?;
    Ok(())
}

/// COMMON allocations follow LLD's input symbol insertion order, then explicit rank.
pub fn sort_commons(
    commons: &mut [(bald_input_types::GlobalId, u64, u64)],
    files: &[FileRef],
    resolution: &Resolution,
    wanted: &[Vec<u8>],
) {
    if commons.len() < 2 {
        return;
    }
    let mut order = FxHashMap::default();
    for file in files {
        for symbol in &file.symbols[file.first_global..] {
            if let Some(id) = resolution.lookup_idx(file.sym_name(symbol)) {
                let next = order.len();
                order.entry(id).or_insert(next);
            }
        }
    }
    let rank: FxHashMap<&[u8], usize> = wanted
        .iter()
        .enumerate()
        .rev()
        .map(|(index, name)| (name.as_slice(), index))
        .collect();
    commons.sort_by_key(|&(id, _, _)| {
        (
            rank.get(resolution.globals[id.index()].name)
                .copied()
                .unwrap_or(usize::MAX),
            order.get(&id).copied().unwrap_or(usize::MAX),
        )
    });
}
