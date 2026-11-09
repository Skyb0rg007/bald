pub mod gnu_text;
pub mod section_order;
use anyhow::Result;
use bald_call_graph_sort as cgsort;
use bald_call_graph_types::{CallGraphProfileSort, NamedCallGraphEdge};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_names::{InitPriority, init_priority};
use bald_layout_bin_order::{collect_call_graph, lay_out, place_first, slot_advance, write_symbol_order};
use bald_layout_bin_script::splitmix64;
use bald_layout_merge_types::{LinkOrderTarget, OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::{OutSecs, ScriptItem, ScriptSecPlan};
use bald_resolve_types::{Definition, Resolution};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
pub fn sort_init_priority(
    files: &[FileRef],
    (relocatable, scripted, lld, sort_names): (bool, bool, bool, bool),
    deletions: &Deletions,
    priority_inputs: &[InputSectionId],
    script_plans: &[ScriptSecPlan],
    outsecs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
) {
    let targets: Vec<OutputSectionId> = (0..outsecs.secs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .filter(|&section| {
            let n = &outsecs.secs[section].name;
            !relocatable
                && !scripted
                && !script_plans.iter().any(|plan| plan.out_sec == section)
                && (matches!(n.as_ref(), b".init_array" | b".fini_array")
                    || lld && matches!(n.as_ref(), b".ctors" | b".dtors"))
        })
        .collect();
    if !targets.is_empty() {
        let mut per_target: Vec<Vec<(InputSectionId, InitPriority)>> = vec![Vec::new(); targets.len()];
        for &section in priority_inputs {
            let Some(os) = placements[section.file().index()][section.section().index()].out_sec.output_section()
            else {
                continue;
            };
            let Some(t) = targets.iter().position(|&target| target == os) else {
                continue;
            };
            let obj = &files[section.file().index()];
            let inm = obj.section_name(&obj.sections[section.section().index()]);
            let oname = &outsecs.secs[os].name;
            per_target[t].push((section, init_priority(inm, oname, lld)));
        }
        for (t, &output_section) in targets.iter().enumerate() {
            let mut contribs = std::mem::take(&mut per_target[t]);
            if lld {
                contribs.sort_by_key(|&(section, prio)| (prio, section));
                if matches!(outsecs.secs[output_section].name.as_ref(), b".ctors" | b".dtors") {
                    let mut ranks = vec![u8::MAX; files.len()];
                    let mut boundaries = false;
                    for &(section, _) in &contribs {
                        let rank = &mut ranks[section.file().index()];
                        if *rank == u8::MAX {
                            *rank = bald_layout_default_names::lld_crt_rank(files[section.file().index()].name);
                        }
                        boundaries |= *rank != 1;
                    }
                    if boundaries {
                        contribs.sort_by_key(|&(section, _)| ranks[section.file().index()]);
                    }
                }
            } else {
                let name = |section: InputSectionId| {
                    let file = files[section.file().index()];
                    file.section_name(&file.sections[section.section().index()])
                };
                let compare =
                    |&(a, pa): &(InputSectionId, bald_layout_bin_names::InitPriority),
                     &(b, pb): &(InputSectionId, bald_layout_bin_names::InitPriority)| {
                        pa.gnu_compare(pb)
                            .unwrap_or_else(|| name(a).cmp(name(b)))
                            .then_with(|| {
                                if !sort_names && pa == init_priority(b".init_array", b".init_array", false) {
                                    std::cmp::Ordering::Equal
                                } else {
                                    let (a, b) = (name(a), name(b));
                                    if outsecs.secs[output_section].name.as_ref() == b".text" {
                                        gnu_text::group(a).cmp(&gnu_text::group(b)).then_with(|| a.cmp(b))
                                    } else {
                                        a.cmp(b)
                                    }
                                }
                            })
                            .then_with(|| a.cmp(&b))
                    };
                if contribs.iter().any(|&(_, p)| p.gnu_compare(p).is_none()) {
                    bald_layout_script_input_order::tree_order(&mut contribs, compare);
                } else {
                    contribs.sort_by(compare);
                }
            }
            outsecs.secs[output_section].size =
                lay_out(files, deletions, placements, contribs.iter().map(|&(section, _)| section), None);
        }
    }
}
pub fn sort_small_data(
    files: &[FileRef],
    deletions: &Deletions,
    outputs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
) {
    if !files.first().is_some_and(|file| {
        matches!(
            file.e_machine,
            bald_elf_types::EM_RISCV
                | bald_elf_types::EM_PPC
                | bald_elf_types::EM_PPC64
                | bald_elf_types::EM_LOONGARCH
                | bald_elf_types::EM_SH
        )
    }) {
        return;
    }
    let Some(&id) = outputs.by_name.get(b".sdata".as_slice()) else {
        return;
    };
    let mut inputs = Vec::new();
    for (fi, file) in files.iter().enumerate() {
        for (si, placement) in placements[fi].iter().enumerate() {
            if placement.out_sec.output_section() == Some(id) {
                let name = file.section_name(&file.sections[si]);
                inputs.push((
                    !(name.starts_with(b".srodata")
                        || name.starts_with(b".sdata2")
                        || name.starts_with(b".gnu.linkonce.s2.")),
                    InputSectionId::from_usize_unchecked(fi, si),
                ));
            }
        }
    }
    if inputs.is_empty() {
        return;
    }
    inputs.sort_by_key(|&(ordinary, section)| (ordinary, section));
    outputs.secs[id].size = lay_out(files, deletions, placements, inputs.into_iter().map(|(_, section)| section), None);
}
pub fn apply_section_ordering(
    files: &[FileRef],
    (relocatable, base): (bool, Option<&bald_script_sections::Sections>),
    (lines, fragment): (&[Vec<u8>], Option<&bald_script_sections::Sections>),
    deletions: &Deletions,
    outsecs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
    incremental: bool,
) -> Result<()> {
    if !relocatable && let Some(fragment) = fragment {
        return section_order::fragment(files, fragment, deletions, outsecs, placements, incremental, base);
    }
    if lines.is_empty() || relocatable || base.is_some() {
        return Ok(());
    }
    let ranks = section_order::Ranks::new(lines);
    let mut wanted: Vec<(usize, InputSectionId)> = Vec::new();
    for (file_index, file) in files.iter().enumerate() {
        for (section, placement) in placements[file_index].iter().enumerate() {
            if placement.out_sec.output_section().is_none() {
                continue;
            }
            let name = file.section_name(&file.sections[section]);
            let line = ranks.get(name);
            if let Some(line) = line {
                wanted.push((line, InputSectionId::from_usize_unchecked(file_index, section)));
            }
        }
    }
    wanted.sort_by_key(|&(line, _)| line);
    let wanted: Vec<InputSectionId> = wanted.into_iter().map(|(_, section)| section).collect();
    bald_layout_bin_order::place_last(&wanted, files, deletions, &mut placements[..], &mut outsecs.secs, incremental);
    Ok(())
}
#[expect(clippy::too_many_arguments, reason = "symbol ordering keeps phase state and independent policies explicit")]
pub fn apply_symbol_order(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    dsos: &[bald_input_types::SharedObject<'_>],
    relocatable: bool,
    scripted: bool,
    lld: bool,
    plans: &mut [ScriptSecPlan],
    symbol_order: &[Vec<u8>],
    folded: &FxHashMap<InputSectionId, InputSectionId>,
    warn_missing: bool,
    deletions: &Deletions,
    outsecs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
    incremental: bool,
) -> Result<()> {
    if !symbol_order.is_empty() && !relocatable && (!scripted || !plans.is_empty()) {
        let wanted = symbol_order_sections(
            diagnostics,
            files,
            resolution,
            lld,
            symbol_order,
            folded,
            warn_missing,
            (dsos, placements),
        );
        place_ranked(&wanted, plans, files, deletions, &mut placements[..], &mut outsecs.secs, incremental)?;
        if lld && !scripted {
            bald_layout_bin_order::place_arrays(&wanted, files, deletions, placements, &mut outsecs.secs, incremental);
        }
    }
    Ok(())
}
#[expect(clippy::too_many_arguments, reason = "ordering diagnostics need final placement and provider state")]
pub fn symbol_order_sections(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    lld: bool,
    symbol_order: &[Vec<u8>],
    folded: &FxHashMap<InputSectionId, InputSectionId>,
    warn_missing: bool,
    providers: (&[bald_input_types::SharedObject<'_>], &[&mut [Placement]]),
) -> Vec<InputSectionId> {
    let mut rank: FxHashMap<&[u8], usize> = FxHashMap::default();
    for (at, name) in symbol_order.iter().enumerate().rev() {
        if rank.insert(name, at).is_some() && lld {
            diagnostics.warn(format_args!("duplicate ordered symbol: {}", String::from_utf8_lossy(name)));
        }
    }
    let mut ranked: Vec<(usize, InputSectionId)> = Vec::with_capacity(symbol_order.len());
    let mut found = vec![false; symbol_order.len()];
    for (at, name) in symbol_order.iter().enumerate() {
        if lld && resolution.lookup(name).is_some_and(|g| matches!(g.def, Definition::Common { .. })) {
            found[at] = true;
        }
        if let Some(g) = resolution.lookup(name)
            && let Definition::Section(r) = g.def
            && let Some(shndx) = files[r.file.index()].sym_real_section(r.sym.index())
        {
            ranked.push((at, InputSectionId::new(r.file, shndx)));
            found[at] = true;
        }
    }
    for (fi, obj) in files.iter().enumerate() {
        for (si, sym) in obj.symbols[..obj.first_global].iter().enumerate().skip(1) {
            if sym.st_name != 0
                && let Some(&at) = rank.get(obj.sym_name(sym))
                && let Some(shndx) = obj.sym_real_section(si)
            {
                ranked.push((at, InputSectionId::from_usize_unchecked(fi, shndx.index())));
                found[at] = true;
            }
        }
    }
    for (_, section) in &mut ranked {
        *section = folded.get(section).copied().unwrap_or(*section);
    }
    ranked.sort_by_key(|&(at, _)| at);
    let mut seen = FxHashSet::default();
    let wanted = (ranked.into_iter()).filter_map(|(_, section)| seen.insert(section).then_some(section)).collect();
    if warn_missing {
        for (name, &found) in symbol_order.iter().zip(&found) {
            bald_symbol_order_warnings::warn(
                diagnostics,
                (files, providers.0, providers.1),
                resolution,
                (name, found, lld),
            );
        }
    }
    wanted
}
#[expect(
    clippy::too_many_arguments,
    reason = "call-graph ordering keeps phase state and independent policies explicit"
)]
pub fn apply_call_graph_order(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output_transaction: &bald_output_io::OutputTransaction,
    files: &[FileRef],
    resolution: &Resolution,
    relocatable: bool,
    scripted: bool,
    plans: &mut [ScriptSecPlan],
    profile_sort: CallGraphProfileSort,
    text_edges: &[NamedCallGraphEdge],
    folded: &FxHashMap<InputSectionId, InputSectionId>,
    print_order: Option<&std::path::Path>,
    mut prefix: Vec<InputSectionId>,
    deletions: &Deletions,
    outsecs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
    incremental: bool,
) -> Result<()> {
    if relocatable || (scripted && plans.is_empty()) {
        return Ok(());
    }
    let object_profiles = text_edges.is_empty();
    let any_profile =
        profile_sort.enabled() && object_profiles && files.iter().any(|f| f.section_features.has_cg_profile());
    let profile_work = profile_sort.enabled() && (any_profile || !text_edges.is_empty());
    if !profile_work && prefix.is_empty() {
        return Ok(());
    }
    let prefix_len = prefix.len();
    let prefix_set: FxHashSet<_> = if profile_work { prefix.iter().copied().collect() } else { FxHashSet::default() };
    let mut order = Vec::new();
    if profile_work {
        let edges =
            collect_call_graph(diagnostics, files, resolution, object_profiles, text_edges, folded, placements)?;
        let covered = !prefix.is_empty()
            && print_order.is_none()
            && edges.iter().all(|edge| prefix_set.contains(&edge.from) && prefix_set.contains(&edge.to));
        if !edges.is_empty() && !covered {
            if edges.len() > u32::MAX as usize / 2 {
                return Err(bald_error::unsupported("call graph has too many edges for u32 node IDs"));
            }
            let mut index: FxHashMap<InputSectionId, cgsort::NodeId> = FxHashMap::default();
            let mut nodes: Vec<InputSectionId> = Vec::new();
            let mut sizes: Vec<u64> = Vec::new();
            let mut node_of =
                |sec: InputSectionId, index: &mut FxHashMap<InputSectionId, cgsort::NodeId>| -> cgsort::NodeId {
                    *index.entry(sec).or_insert_with(|| {
                        nodes.push(sec);
                        let (size, _) = files[sec.file().index()].section_geometry(sec.section().index());
                        sizes.push(size);
                        cgsort::NodeId::from_usize_unchecked(nodes.len() - 1)
                    })
                };
            let mut graph: Vec<cgsort::Edge> = Vec::with_capacity(edges.len());
            for edge in &edges {
                let from = node_of(edge.from, &mut index);
                let to = node_of(edge.to, &mut index);
                graph.push(cgsort::Edge { from, to, weight: edge.weight });
            }
            let node_order = match profile_sort {
                CallGraphProfileSort::Cdsort => cgsort::cdsort::sort(&sizes, &graph),
                CallGraphProfileSort::None | CallGraphProfileSort::Hfsort => cgsort::sort(&sizes, &graph),
            };
            let graph_order: Vec<InputSectionId> = node_order.into_iter().map(|node| nodes[node.index()]).collect();
            if let Some(path) = print_order {
                write_symbol_order(path, output_transaction, &graph_order, files, resolution)?;
            }
            order = graph_order;
        }
    }
    if !prefix.is_empty() {
        prefix.reserve_exact(order.len());
        prefix.extend(order.into_iter().filter(|section| !prefix_set.contains(section)));
        order = prefix;
    }
    if !order.is_empty() {
        place_ranked(&order, plans, files, deletions, &mut placements[..], &mut outsecs.secs, incremental)?;
    }
    if prefix_len != 0 {
        bald_layout_bin_order::place_arrays(
            &order[..prefix_len],
            files,
            deletions,
            placements,
            &mut outsecs.secs,
            incremental,
        );
    }
    Ok(())
}
#[expect(clippy::too_many_arguments, reason = "section ordering keeps phase state and independent policies explicit")]
pub fn apply_section_order(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    relocatable: bool,
    scripted: bool,
    section_order: &bald_args_elf::SectionOrder,
    deletions: &Deletions,
    outsecs: &mut OutSecs,
    placements: &mut [&mut [Placement]],
    incremental: bool,
) {
    let sort =
        matches!(section_order, bald_args_elf::SectionOrder::SortByName | bald_args_elf::SectionOrder::SortByAlignment);
    if *section_order != bald_args_elf::SectionOrder::Input && !relocatable {
        if scripted && sort {
        } else if scripted {
            diagnostics.warn(format_args!(
                "--reverse-sections/--shuffle-sections: the script's order governs, leaving it alone"
            ));
        } else {
            let fixed = |name: &[u8]| {
                matches!(
                    name,
                    b".init_array"
                        | b".fini_array"
                        | b".preinit_array"
                        | b".ctors"
                        | b".dtors"
                        | b".eh_frame"
                        | b".init"
                        | b".fini"
                )
            };
            let mut members: FxHashMap<OutputSectionId, Vec<(u64, InputSectionId)>> = FxHashMap::default();
            for (fi, file) in placements.iter().enumerate() {
                for (shndx, p) in file.iter().enumerate() {
                    if let Some(output_section) = p.out_sec.output_section()
                        && !fixed(&outsecs.secs[output_section].name)
                        && (!sort || outsecs.secs[output_section].script_index().is_none())
                    {
                        members
                            .entry(output_section)
                            .or_default()
                            .push((p.offset, InputSectionId::from_usize_unchecked(fi, shndx)));
                    }
                }
            }
            let mut secs: Vec<OutputSectionId> = members.keys().copied().collect();
            secs.sort_unstable();
            for output_section in secs {
                let mut list = members.remove(&output_section).unwrap();
                list.sort_unstable();
                match section_order {
                    bald_args_elf::SectionOrder::Reverse => list.reverse(),
                    &bald_args_elf::SectionOrder::Shuffle(seed) => {
                        shuffle(&mut list, seed, output_section);
                    }
                    bald_args_elf::SectionOrder::ShuffleMatching(rules) => {
                        for (glob, seed) in rules.iter() {
                            let (glob, seed) = (bald_symbol_pattern::Pattern::parse(glob), *seed);
                            let places: Vec<usize> = (0..list.len())
                                .filter(|&at| {
                                    let section = list[at].1;
                                    let file = &files[section.file().index()];
                                    let header = &file.sections[section.section().index()];
                                    glob.matches(file.section_name(header))
                                })
                                .collect();
                            let mut matched: Vec<_> = places.iter().map(|&at| list[at]).collect();
                            if seed == u64::MAX {
                                matched.reverse();
                            } else {
                                shuffle(&mut matched, seed, output_section);
                            }
                            for (&at, section) in places.iter().zip(matched) {
                                list[at] = section;
                            }
                        }
                    }
                    bald_args_elf::SectionOrder::SortByName => list.sort_by(|a, b| {
                        let name = |(_, s): &(u64, InputSectionId)| {
                            let file = &files[s.file().index()];
                            file.section_name(&file.sections[s.section().index()])
                        };
                        let (a, b) = (name(a), name(b));
                        if outsecs.secs[output_section].name.as_ref() == b".text" {
                            gnu_text::group(a).cmp(&gnu_text::group(b)).then_with(|| a.cmp(b))
                        } else {
                            a.cmp(b)
                        }
                    }),
                    bald_args_elf::SectionOrder::SortByAlignment => list.sort_by_key(|&(_, s)| {
                        let file = &files[s.file().index()];
                        let section = &file.sections[s.section().index()];
                        let group = if outsecs.secs[output_section].name.as_ref() == b".text" {
                            gnu_text::group(file.section_name(section))
                        } else {
                            0
                        };
                        (group, std::cmp::Reverse(section.sh_addralign))
                    }),
                    bald_args_elf::SectionOrder::Input => {}
                }
                let output = &outsecs.secs[output_section];
                let size = lay_out(
                    files,
                    deletions,
                    placements,
                    list.iter().map(|&(_, section)| section),
                    incremental.then_some(&output.name[..]),
                );
                outsecs.secs[output_section].size = size;
            }
        }
    }
}
#[expect(clippy::wildcard_enum_match_arm)]
#[expect(clippy::too_many_arguments, reason = "Independent layout phase inputs")]
pub fn apply_link_order(
    _diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    deletions: &Deletions,
    (link_order_inputs, plans): (&[InputSectionId], &mut [ScriptSecPlan]),
    outsecs: &mut [OutputSection],
    placements: &mut [&mut [Placement]],
    (incremental, lld, defer_mixed): (bool, bool, bool),
    addresses: Option<&[u64]>,
) -> Vec<LinkOrderTarget> {
    let mut link_order_targets: Vec<LinkOrderTarget> = Vec::new();
    if !link_order_inputs.is_empty() {
        let outputs: Vec<Option<OutputSectionId>> = link_order_inputs
            .par_iter()
            .map(|section| placements[section.file().index()][section.section().index()].out_sec.output_section())
            .collect();
        let mut by_out: FxHashMap<OutputSectionId, Vec<InputSectionId>> = FxHashMap::default();
        for (&section, output_section) in link_order_inputs.iter().zip(outputs) {
            if let Some(output_section) = output_section {
                by_out.entry(output_section).or_default().push(section);
            }
        }
        let mut outs: Vec<OutputSectionId> = by_out.keys().copied().collect();
        outs.sort_unstable();
        let mut slot = vec![u32::MAX; outsecs.len()];
        for (i, out) in outs.iter().enumerate() {
            slot[out.index()] = i as u32;
        }
        let counts = placements
            .par_iter()
            .map(|file| {
                let mut counts = vec![0usize; outs.len()];
                for p in file.iter() {
                    if let Some(output_section) = p.out_sec.output_section()
                        && let Some(&i) = slot.get(output_section.index())
                        && i != u32::MAX
                    {
                        counts[i as usize] += 1;
                    }
                }
                counts
            })
            .reduce(
                || vec![0usize; outs.len()],
                |mut a, b| {
                    a.iter_mut().zip(b).for_each(|(a, b)| *a += b);
                    a
                },
            );
        let total: FxHashMap<OutputSectionId, usize> = outs.iter().copied().zip(counts).collect();
        let planned: FxHashMap<InputSectionId, u64> = (plans.iter())
            .flat_map(|plan| plan.items.iter().enumerate())
            .filter_map(|(at, item)| match item {
                ScriptItem::Input { section, .. } => Some((*section, at as u64)),
                _ => None,
            })
            .collect();
        for out_idx in outs {
            let mut contribs = by_out.remove(&out_idx).unwrap();
            if total[&out_idx] != contribs.len() {
                contribs = placements
                    .iter()
                    .enumerate()
                    .flat_map(|(fi, rows)| {
                        rows.iter().enumerate().filter_map(move |(si, row)| {
                            (row.out_sec.output_section() == Some(out_idx))
                                .then_some(InputSectionId::from_usize_unchecked(fi, si))
                        })
                    })
                    .collect();
            }
            let target_of = |section: InputSectionId| -> Option<(OutputSectionId, u64)> {
                let obj = &files[section.file().index()];
                let header = &obj.sections[section.section().index()];
                if header.sh_flags & bald_elf_types::SHF_LINK_ORDER == 0 || header.sh_link == 0 {
                    return None;
                }
                let link = header.sh_link as usize;
                let p = placements[section.file().index()].get(link)?;
                let target = InputSectionId::from_usize_unchecked(section.file().index(), link);
                let offset = planned.get(&target).copied().unwrap_or(p.offset);
                p.out_sec.output_section().map(|section| (section, offset))
            };
            if lld
                && defer_mixed
                && addresses.is_none()
                && outsecs[out_idx].sh_type != 0x7000_0001
                && contribs.len() > 1
            {
                let mut first = None;
                let mut mixed = false;
                let n = contribs.len();
                for index in [0, 1, n / 3, n / 2, n / 3 * 2, n - 2, n - 1] {
                    if let Some((target, _)) = target_of(contribs[index]) {
                        if let Some(first) = first {
                            mixed |= target != first;
                        } else {
                            first = Some(target);
                        }
                    }
                }
                if mixed {
                    link_order_targets.push(LinkOrderTarget { section: out_idx, target: out_idx });
                    link_order_targets.push(LinkOrderTarget { section: out_idx, target: first.unwrap() });
                    continue;
                }
            }
            let mut keyed: Vec<_> = contribs
                .par_iter()
                .map(|&section| {
                    let target = target_of(section);
                    (target.is_none(), target.unwrap_or((OutputSectionId::from_u32(0), 0)), section)
                })
                .collect();
            let mut targets = keyed.iter().filter(|key| !key.0).map(|key| key.1.0);
            let target_sec = targets.next();
            let mixed = target_sec.is_some_and(|first| targets.any(|t| t != first));
            const SHT_ARM_EXIDX: u32 = 0x7000_0001;
            let exidx = outsecs[out_idx].sh_type == SHT_ARM_EXIDX;
            if mixed && !exidx && addresses.is_none() {
                link_order_targets.push(LinkOrderTarget { section: out_idx, target: out_idx });
            }
            keyed.par_sort_unstable_by_key(|&(unlinked, target, section)| {
                (
                    if lld { unlinked } else { !unlinked },
                    addresses.map_or_else(
                        || {
                            if mixed && !lld && plans.is_empty() {
                                (u64::from({
                                    let s = &outsecs[target.0];
                                    bald_layout_script_order::rank::section_rank(&s.name, s.flags, s.sh_type)
                                }) << 32)
                                    | u64::from(target.0.get())
                            } else {
                                u64::from(target.0.get())
                            }
                        },
                        |a| a[target.0.index()],
                    ),
                    target.1,
                    section,
                )
            });
            if let Some(target) = if lld { keyed.iter().find(|key| !key.0).map(|key| key.1.0) } else { target_sec } {
                link_order_targets.push(LinkOrderTarget { section: out_idx, target });
            }
            if let Some(plan) = plans.iter_mut().find(|p| p.out_sec == out_idx) {
                let ranks: FxHashMap<_, _> = keyed.iter().enumerate().map(|(rank, key)| (key.2, rank)).collect();
                for group in &mut plan.order_groups {
                    let range = group.range_mut().clone();
                    let positions: Vec<_> =
                        range.filter(|&i| matches!(plan.items[i], ScriptItem::Input { .. })).collect();
                    let mut items: Vec<_> = positions.iter().map(|&i| plan.items[i].clone()).collect();
                    items.sort_by_key(|item| match item {
                        ScriptItem::Input { section, .. } => ranks.get(section).copied().unwrap_or(usize::MAX),
                        _ => usize::MAX,
                    });
                    for (at, item) in positions.into_iter().zip(items) {
                        plan.items[at] = item;
                    }
                }
            }
            let output_name = &outsecs[out_idx].name;
            let geometry: Vec<(u64, u64)> = keyed
                .par_iter()
                .map(|&(_, _, section)| {
                    let file = &files[section.file().index()];
                    let (size, align) = file.section_geometry(section.section().index());
                    let size = size - deletions.total(section);
                    let header = &file.sections[section.section().index()];
                    let advance = if incremental {
                        slot_advance(header.sh_type, header.sh_flags, output_name, size)
                    } else {
                        size
                    };
                    (advance, align)
                })
                .collect();
            let mut size = 0u64;
            for (&(_, _, section), (sec_size, align)) in keyed.iter().zip(geometry) {
                size = bald_arithmetic::align_up_pow2(size, align);
                placements[section.file().index()][section.section().index()].offset = size;
                size += sec_size;
            }
            outsecs[out_idx].size = size;
        }
    }
    link_order_targets
}
fn shuffle<T>(list: &mut [T], seed: u64, output_section: OutputSectionId) {
    for i in (1..list.len()).rev() {
        let j = (splitmix64(seed ^ ((output_section.get() as u64) << 32) ^ (i as u64).wrapping_mul(0x9E37))
            % (i as u64 + 1)) as usize;
        list.swap(i, j);
    }
}
fn place_ranked(
    wanted: &[InputSectionId],
    plans: &mut [ScriptSecPlan],
    files: &[FileRef],
    deletions: &Deletions,
    placements: &mut [&mut [Placement]],
    outsecs: &mut [bald_layout_merge_types::OutputSection],
    incremental: bool,
) -> Result<()> {
    if plans.is_empty() {
        place_first(wanted, files, deletions, placements, outsecs, incremental);
        return Ok(());
    }
    let ranks = wanted.iter().copied().enumerate().map(|(rank, id)| (id, rank)).collect();
    let link_order_inputs: Vec<_> = files
        .iter()
        .enumerate()
        .flat_map(|(fi, file)| {
            file.sections
                .iter()
                .enumerate()
                .filter(|(_, header)| header.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0)
                .map(move |(si, _)| InputSectionId::from_usize_unchecked(fi, si))
        })
        .collect();
    bald_layout_bin_script::order_profile_inputs(files, &link_order_inputs, plans, &ranks, |id| {
        let file = files[id.file().index()];
        !matches!(file.section_name(&file.sections[id.section().index()]), b".init" | b".fini")
    })?;
    let planned: FxHashSet<_> = plans.iter().map(|plan| plan.out_sec).collect();
    let orphans: Vec<_> = wanted
        .iter()
        .copied()
        .filter(|id| {
            placements[id.file().index()][id.section().index()]
                .out_sec
                .output_section()
                .is_some_and(|output| !planned.contains(&output))
        })
        .collect();
    place_first(&orphans, files, deletions, placements, outsecs, incremental);
    Ok(())
}
pub fn shuffle_plans(files: &[FileRef], plans: &mut [ScriptSecPlan], order: &bald_args_elf::SectionOrder) {
    for plan in plans {
        for group in &plan.order_groups {
            let bald_layout_script_types::ScriptOrderGroup::Unsorted(range) = group else { continue };
            let positions: Vec<_> =
                range.clone().filter(|&at| matches!(plan.items[at], ScriptItem::Input { .. })).collect();
            let mut items: Vec<_> = positions.iter().map(|&at| plan.items[at].clone()).collect();
            match order {
                bald_args_elf::SectionOrder::Reverse => items.reverse(),
                bald_args_elf::SectionOrder::Shuffle(seed) => shuffle(&mut items, *seed, plan.out_sec),
                bald_args_elf::SectionOrder::ShuffleMatching(rules) => {
                    for (pattern, seed) in rules.iter() {
                        let pattern = bald_symbol_pattern::Pattern::parse(pattern);
                        let positions: Vec<_> = items
                            .iter()
                            .enumerate()
                            .filter_map(|(index, item)| {
                                let ScriptItem::Input { section, .. } = item else { return None };
                                let file = files[section.file().index()];
                                pattern
                                    .matches(file.section_name(&file.sections[section.section().index()]))
                                    .then_some(index)
                            })
                            .collect();
                        let mut selected: Vec<_> = positions.iter().map(|&index| items[index].clone()).collect();
                        if *seed == u64::MAX {
                            selected.reverse();
                        } else {
                            shuffle(&mut selected, *seed, plan.out_sec);
                        }
                        for (index, item) in positions.into_iter().zip(selected) {
                            items[index] = item;
                        }
                    }
                }
                bald_args_elf::SectionOrder::Input
                | bald_args_elf::SectionOrder::SortByName
                | bald_args_elf::SectionOrder::SortByAlignment => {}
            }
            for (index, item) in positions.into_iter().zip(items) {
                plan.items[index] = item;
            }
        }
    }
}
pub fn shuffle_before_ordering(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    (lld, relocatable, scripted, incremental): (bool, bool, bool, bool),
    order: &bald_args_elf::SectionOrder,
    deletions: &Deletions,
    (outsecs, placements, plans): (&mut OutSecs, &mut [&mut [Placement]], &mut [ScriptSecPlan]),
) -> bool {
    let early = lld
        && matches!(
            order,
            bald_args_elf::SectionOrder::Reverse
                | bald_args_elf::SectionOrder::Shuffle(_)
                | bald_args_elf::SectionOrder::ShuffleMatching(_)
        );
    if early && !relocatable {
        if scripted {
            shuffle_plans(files, plans, order);
        } else {
            apply_section_order(diagnostics, files, false, false, order, deletions, outsecs, placements, incremental);
        }
    }
    early
}
