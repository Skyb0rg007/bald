use anyhow::{Context, Result};
use bald_macho_atoms::Folds;
use bald_macho_core::{MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, InputSectionId, OutputSectionId};
use bald_macho_input::MachoObject;
use bald_macho_live_state::LiveSections;
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::FxHashMap;

pub struct Plan {
    pub output: Vec<OutSec>,
    pub placements: MachoPlacements,
}

/// A kept atom, its section-name key, and what layout reads of it.
struct Kept {
    atom: AtomId,
    key: usize,
    size: u64,
    align_pow2: u32,
    align_modulus: u64,
    flags: u32,
}

pub fn merge(
    order_file: Option<&[BytePattern]>,
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&LiveSections>,
    (incremental, bounded): (bool, &[(&str, &str)]),
    header: &bald_macho_core::HeaderOptions,
) -> Result<Plan> {
    let routing = bald_macho_section_renames::Routing::new(header)?;
    if routing.active() {
        merge_impl::<true>(
            order_file,
            objects,
            folds,
            live,
            (incremental, bounded),
            header.separate_cstring_literals,
            &routing,
        )
    } else {
        merge_impl::<false>(
            order_file,
            objects,
            folds,
            live,
            (incremental, bounded),
            header.separate_cstring_literals,
            &routing,
        )
    }
}

fn merge_impl<const ROUTED: bool>(
    order_file: Option<&[BytePattern]>,
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&LiveSections>,
    (incremental, bounded): (bool, &[(&str, &str)]),
    separate_cstring_literals: bool,
    routing: &bald_macho_section_renames::Routing,
) -> Result<Plan> {
    use rayon::prelude::*;
    let mut visit = visit_order(order_file, objects);
    if order_file.is_none() {
        visit.sort_by_key(|atom| {
            let section = &objects[atom.object().index()].sections[atom.section().index()];
            section.is_zerofill() && section.size >= 1 << 30
        });
    }
    // Hashing each atom's section names is most of the cost here, and there
    // are only a few distinct pairs. Key every kept atom in parallel; the
    // serial layout below then numbers output sections by first use.
    let keys: Vec<(&str, &str)> = objects
        .par_iter()
        .fold(rustc_hash::FxHashSet::default, |mut keys, object| {
            for section in &object.sections {
                keys.insert(section_names::<ROUTED>(
                    section,
                    separate_cstring_literals,
                    routing,
                ));
            }
            keys
        })
        .reduce(rustc_hash::FxHashSet::default, |mut left, right| {
            left.extend(right);
            left
        })
        .into_iter()
        .collect();
    let key_ids: FxHashMap<(&str, &str), usize> = keys
        .iter()
        .enumerate()
        .map(|(id, &key)| (key, id))
        .collect();
    // With what layout reads, so the serial pass need not stream every
    // section record again.
    let kept: Vec<Kept> = visit
        .par_iter()
        .filter_map(|&atom| {
            let section = &objects[atom.object().index()].sections[atom.section().index()];
            (!should_skip(section, folds, live, atom)).then(|| Kept {
                atom,
                key: key_ids[&section_names::<ROUTED>(section, separate_cstring_literals, routing)],
                size: section.size,
                align_pow2: section.align_pow2,
                align_modulus: section.alignment_padding(0),
                flags: section.flags,
            })
        })
        .collect();
    // DWARF frames get slack only while they stay small enough for compact
    // unwind to name, which the recorded state decides the same way.
    let frames: u64 = (kept.iter())
        .filter(|kept| {
            let section =
                &objects[kept.atom.object().index()].sections[kept.atom.section().index()];
            section.segname == "__TEXT" && section.sectname == "__eh_frame"
        })
        .map(|kept| kept.size)
        .sum();
    let frames_slack = bald_macho_core::eh_frame_slack(frames);
    let mut output = Vec::new();
    let mut output_of_key: Vec<Option<usize>> = vec![None; keys.len()];
    let mut placements = MachoPlacements::new(objects.iter().map(|object| object.sections.len()));
    for Kept {
        atom,
        key,
        size,
        align_pow2,
        align_modulus,
        flags,
    } in kept
    {
        let index = *output_of_key[key].get_or_insert_with(|| {
            let section = &objects[atom.object().index()].sections[atom.section().index()];
            output.push(OutSec {
                segname: section_names::<ROUTED>(section, separate_cstring_literals, routing)
                    .0
                    .to_owned(),
                sectname: section_names::<ROUTED>(section, separate_cstring_literals, routing)
                    .1
                    .to_owned(),
                flags: section.flags,
                align_pow2: section.align_pow2,
                size: 0,
                addr: 0,
                offset: 0,
                zerofill: section.is_zerofill(),
                reserved1: 0,
                reserved2: 0,
                parts: Vec::new(),
            });
            output.len() - 1
        });
        let out = &mut output[index];
        if out.flags & bald_macho_types::SECTION_TYPE != flags & bald_macho_types::SECTION_TYPE
            && !objects[atom.object().index()].sections[atom.section().index()]
                .compatible_type(out.flags)
        {
            anyhow::bail!(
                "{}: section ({},{}) has conflicting section types {:#x} and {:#x}",
                objects[atom.object().index()].name,
                out.segname,
                out.sectname,
                out.flags & bald_macho_types::SECTION_TYPE,
                flags & bald_macho_types::SECTION_TYPE,
            );
        }
        out.align_pow2 = out.align_pow2.max(align_pow2);
        out.flags |= flags
            & (bald_macho_types::S_ATTR_PURE_INSTRUCTIONS
                | bald_macho_types::S_ATTR_SOME_INSTRUCTIONS);
        let alignment = 1u64
            .checked_shl(align_pow2)
            .context("Mach-O input-section alignment exponent is too large")?;
        out.size = out
            .size
            .checked_add(align_modulus.wrapping_sub(out.size) & (alignment - 1))
            .context("merged Mach-O output section exceeds u64")?;
        let offset = out.size;
        out.parts.push((atom, offset));
        // An incremental image gives atoms a slot to grow into, except in a
        // section whose `section$` bounds would then span the gaps.
        let slot =
            if incremental && !bounded.contains(&(out.segname.as_str(), out.sectname.as_str())) {
                bald_macho_core::incremental_atom_slot(
                    &out.segname,
                    &out.sectname,
                    flags,
                    size,
                    frames_slack,
                )
            } else {
                size
            };
        out.size = out
            .size
            .checked_add(slot)
            .context("merged Mach-O output section exceeds u64")?;
        placements.set(
            atom,
            Some(Placement {
                out_sec: OutputSectionId::from_usize_unchecked(index),
                offset,
            }),
        );
    }
    for (&atom, &representative) in folds {
        placements.set(atom, placements.get(representative));
    }
    Ok(Plan { output, placements })
}

fn should_skip(
    section: &bald_macho_input::MachoSection,
    folds: &Folds,
    live: Option<&LiveSections>,
    atom: AtomId,
) -> bool {
    section.segname == "__LD"
        || section.sectname == "__compact_unwind"
        || section.segname == "__LLVM"
        || section.segname == "__DWARF"
        || section.is_addrsig()
        || folds.contains_key(&atom)
        || live.is_some_and(|sections| sections.get(atom) != Some(true))
}

fn visit_order(order_file: Option<&[BytePattern]>, objects: &[MachoObject]) -> Vec<AtomId> {
    let default = || {
        objects
            .iter()
            .enumerate()
            .flat_map(|(object, input)| {
                (0..input.sections.len())
                    .map(move |section| AtomId::from_indices_unchecked(object, section))
            })
            .collect()
    };
    let Some(order) = order_file else {
        return default();
    };
    let mut rank: FxHashMap<&[u8], usize> =
        FxHashMap::with_capacity_and_hasher(order.len(), Default::default());
    let mut qualified: FxHashMap<(&[u8], &[u8]), usize> = FxHashMap::default();
    for (index, record) in order.iter().enumerate() {
        let line = record.as_bytes();
        let qualifier = if line.contains(&b':') {
            [b".o:".as_slice(), b".o):".as_slice()]
                .into_iter()
                .find_map(|end| {
                    line.windows(end.len())
                        .position(|part| part == end)
                        .map(|at| at + end.len() - 1)
                })
        } else {
            None
        };
        if let Some(colon) = qualifier {
            let name = bald_symbol_pattern::bytes::trim_list_space(&line[colon + 1..]);
            qualified.entry((&line[..colon], name)).or_insert(index);
        } else {
            rank.entry(line).or_insert(index);
        }
    }
    let mut ranked = Vec::new();
    let mut rest = Vec::new();
    for (object_index, object) in objects.iter().enumerate() {
        // LLVM uses an object basename, or archive-basename(member-basename).
        // Paths written into a qualifier deliberately do not match that key.
        let object_key = if qualified.is_empty() {
            std::borrow::Cow::Borrowed("")
        } else if object.name.ends_with(')')
            && let Some((archive, member)) = object.name.rsplit_once('(')
        {
            std::borrow::Cow::Owned(format!(
                "{}({}",
                archive.rsplit('/').next().unwrap_or(archive),
                member.rsplit('/').next().unwrap_or(member)
            ))
        } else {
            std::borrow::Cow::Borrowed(object.name.rsplit('/').next().unwrap_or(&object.name))
        };
        let mut best: FxHashMap<InputSectionId, usize> = FxHashMap::default();
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            let name = object.sym_name(symbol);
            let listed = rank.get(name).copied();
            let constrained = if qualified.is_empty() {
                None
            } else {
                qualified.get(&(object_key.as_bytes(), name)).copied()
            };
            if let Some(symbol_rank) = listed.into_iter().chain(constrained).min() {
                let section = object.sym_sect[symbol_index];
                let current = best.entry(section).or_insert(symbol_rank);
                *current = (*current).min(symbol_rank);
            }
        }
        for section in 0..object.sections.len() {
            match best.get(&InputSectionId::from_usize_unchecked(section)) {
                Some(&section_rank) => ranked.push((
                    section_rank,
                    AtomId::from_indices_unchecked(object_index, section),
                )),
                None => rest.push(AtomId::from_indices_unchecked(object_index, section)),
            }
        }
    }
    ranked.sort_unstable();
    ranked
        .into_iter()
        .map(|(_, atom)| atom)
        .chain(rest)
        .collect()
}

fn section_names<'a, const ROUTED: bool>(
    section: &'a bald_macho_input::MachoSection,
    separate: bool,
    routing: &'a bald_macho_section_renames::Routing,
) -> (&'a str, &'a str) {
    let names = match (section.segname.as_str(), section.sectname.as_str()) {
        ("__TEXT", "__StaticInit") => ("__TEXT", "__text"),
        ("__IMPORT", "__pointers") => ("__DATA", "__nl_symbol_ptr"),
        (segment, name) if section.sect_type() == 0x2 => {
            bald_macho_literal_fold::literal_names(segment, name, separate)
        }
        names => names,
    };
    if ROUTED {
        routing.input(names.0, names.1)
    } else {
        names
    }
}
