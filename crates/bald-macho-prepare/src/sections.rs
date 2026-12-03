use anyhow::{Context, Result};
use bald_macho_atoms::Folds;
use bald_macho_core::{MachoPlacements, OutSec, Placement};
use bald_macho_ids::{AtomId, OutputSectionId};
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
    (order_file, profiled): (Option<&[BytePattern]>, bool),
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&LiveSections>,
    (incremental, bounded): (bool, &[(&str, &str)]),
    header: &bald_macho_core::HeaderOptions,
) -> Result<Plan> {
    let routing = bald_macho_section_renames::Routing::new(header)?;
    if routing.active() {
        merge_impl::<true>(
            (order_file, profiled),
            objects,
            folds,
            live,
            (incremental, bounded),
            header.separate_cstring_literals,
            &routing,
        )
    } else {
        merge_impl::<false>(
            (order_file, profiled),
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
    (order_file, profiled): (Option<&[BytePattern]>, bool),
    objects: &[MachoObject],
    folds: &Folds,
    live: Option<&LiveSections>,
    (incremental, bounded): (bool, &[(&str, &str)]),
    separate_cstring_literals: bool,
    routing: &bald_macho_section_renames::Routing,
) -> Result<Plan> {
    use rayon::prelude::*;
    let (mut visit, prefix) = bald_macho_order_file::order(order_file, objects);
    if profiled {
        bald_macho_call_graph_order::order(objects, folds, live, &mut visit, prefix)?;
    }
    // Key atoms in parallel, then number output sections by first use.
    let keys: Vec<(&str, &str)> = objects
        .par_iter()
        .fold(rustc_hash::FxHashSet::default, |mut keys, object| {
            let mut previous = None;
            for section in &object.sections {
                let key = section_names::<ROUTED>(section, separate_cstring_literals, routing);
                if previous != Some(key) {
                    keys.insert(key);
                    previous = Some(key);
                }
            }
            keys
        })
        .reduce(rustc_hash::FxHashSet::default, |mut left, right| {
            left.extend(right);
            left
        })
        .into_iter()
        .collect();
    let key_ids: FxHashMap<(&str, &str), usize> = keys.iter().enumerate().map(|(id, &key)| (key, id)).collect();
    let mut kept: Vec<Kept> = visit
        .par_iter()
        .map_init(
            || None,
            |previous, &atom| {
                let section = &objects[atom.object().index()].sections[atom.section().index()];
                (!should_skip(section, folds, live, atom)).then(|| {
                    let key = section_names::<ROUTED>(section, separate_cstring_literals, routing);
                    let id = if let Some((prior, id)) = *previous
                        && prior == key
                    {
                        id
                    } else {
                        let id = key_ids[&key];
                        *previous = Some((key, id));
                        id
                    };
                    Kept {
                        atom,
                        key: id,
                        size: section.size,
                        align_pow2: section.align_pow2,
                        align_modulus: section.alignment_padding(0),
                        flags: section.flags,
                    }
                })
            },
        )
        .filter_map(std::convert::identity)
        .collect();
    let large_zerofill = |kept: &Kept| {
        use bald_macho_types::{S_THREAD_LOCAL_ZEROFILL, S_ZEROFILL, SECTION_TYPE};
        kept.size >= 1 << 30 && matches!(kept.flags & SECTION_TYPE, S_ZEROFILL | S_THREAD_LOCAL_ZEROFILL)
    };
    if order_file.is_none() && kept.iter().any(large_zerofill) {
        kept.sort_by_key(large_zerofill);
    }
    // DWARF frames get slack only while they stay small enough for compact
    // unwind to name, which the recorded state decides the same way.
    let slack = if incremental {
        let frames: u64 = (kept.iter())
            .filter(|kept| {
                let section = &objects[kept.atom.object().index()].sections[kept.atom.section().index()];
                section.in_segment(bald_macho_types::Segment::Text)
                    && section.is_section(bald_macho_types::SectionKind::EhFrame)
            })
            .map(|kept| kept.size)
            .sum();
        // Code takes the roomiest slots that keep it within a branch's reach.
        let code: Vec<u64> = (kept.iter().filter(|kept| kept.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS != 0))
            .map(|kept| kept.size)
            .collect();
        let arm64 = objects.first().is_some_and(|object| object.cputype == bald_macho_types::CPU_TYPE_ARM64);
        bald_input_types::IncrementalSlack {
            frames: bald_macho_core::eh_frame_slack(frames),
            code: bald_input_types::incremental_code_level(&code, arm64),
        }
    } else {
        bald_input_types::IncrementalSlack::default()
    };
    let mut output = Vec::new();
    let mut output_of_key: Vec<Option<usize>> = vec![None; keys.len()];
    let mut placements = MachoPlacements::new(objects.iter().map(|object| object.sections.len()));
    for Kept { atom, key, size, align_pow2, align_modulus, flags } in kept {
        let index = *output_of_key[key].get_or_insert_with(|| {
            let section = &objects[atom.object().index()].sections[atom.section().index()];
            output.push(OutSec {
                segname: section_names::<ROUTED>(section, separate_cstring_literals, routing).0.to_owned(),
                sectname: section_names::<ROUTED>(section, separate_cstring_literals, routing).1.to_owned(),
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
            && !objects[atom.object().index()].sections[atom.section().index()].compatible_type(out.flags)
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
        out.flags |= flags & (bald_macho_types::S_ATTR_PURE_INSTRUCTIONS | bald_macho_types::S_ATTR_SOME_INSTRUCTIONS);
        let alignment = 1u64.checked_shl(align_pow2).context("Mach-O input-section alignment exponent is too large")?;
        out.size = out
            .size
            .checked_add(align_modulus.wrapping_sub(out.size) & (alignment - 1))
            .context("merged Mach-O output section exceeds u64")?;
        let offset = out.size;
        out.parts.push((atom, offset));
        // An incremental image gives atoms a slot to grow into, except in a
        // section whose `section$` bounds would then span the gaps.
        let slot = if incremental && !bounded.contains(&(out.segname.as_str(), out.sectname.as_str())) {
            bald_macho_core::incremental_atom_slot(&out.segname, &out.sectname, flags, size, slack)
        } else {
            size
        };
        out.size = out.size.checked_add(slot).context("merged Mach-O output section exceeds u64")?;
        placements.set(atom, Some(Placement { out_sec: OutputSectionId::from_usize_unchecked(index), offset }));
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
    use bald_macho_types::Segment;
    (section.in_segment(Segment::Ld) || section.in_segment(Segment::Llvm) || section.in_segment(Segment::Dwarf))
        || section.is_section(bald_macho_types::SectionKind::CompactUnwind)
        || section.is_addrsig()
        || folds.contains_key(&atom)
        || live.is_some_and(|sections| sections.get(atom) != Some(true))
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
    if ROUTED { routing.input(names.0, names.1) } else { routing.unrouted(names.0, names.1) }
}
