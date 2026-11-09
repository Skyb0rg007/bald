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
    // Constructor/destructor priority (GNU ld's SORT_BY_INIT_PRIORITY). Input sections `.init_array.<N>` / `.fini_array.<N>` must be laid out by their
    // numeric suffix ascending, with the unsuffixed `.init_array`/`.fini_array` (default priority) last, so a constructor(101) in a later object still
    // runs before a constructor(200) in an earlier one. Classification recorded the few contributors. Not in a relocatable link: there the
    // priority sections keep their own names for the final link to sort, and this pass assigns the section size from what was recorded.
    let targets: Vec<OutputSectionId> = (0..outsecs.secs.len())
        .map(OutputSectionId::from_usize_unchecked)
        .filter(|&section| {
            let n = &outsecs.secs[section].name;
            // Under a script, `KEEP(*(SORT_BY_NAME(.init_array.*)))` — or its absence — is the answer; this implicit sort would fight it and
            // would resize the section from a contributor list the script's own routing never filled.
            !relocatable
                && !scripted
                && !script_plans.iter().any(|plan| plan.out_sec == section)
                && (matches!(n.as_ref(), b".init_array" | b".fini_array")
                    || lld && matches!(n.as_ref(), b".ctors" | b".dtors"))
        })
        .collect();
    if !targets.is_empty() {
        // There is at most one `.init_array` and one `.fini_array` output section (get_sec interns by name).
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
            // LLD keeps input order at equal priorities; GNU breaks ties by name, including old .ctors/.dtors folded into modern arrays.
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
                        // Stable grouping preserves the priority/input order within each rank.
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
                // The comparator is non-total only for invalid suffixed priorities.
                // Keep the ordinary, fully numeric path O(n log n).
                if contribs.iter().any(|&(_, p)| p.gnu_compare(p).is_none()) {
                    bald_layout_script_input_order::tree_order(&mut contribs, compare);
                } else {
                    contribs.sort_by(compare);
                }
            }
            // No code goes here: nothing takes a slot.
            outsecs.secs[output_section].size =
                lay_out(files, deletions, placements, contribs.iter().map(|&(section, _)| section), None);
        }
    }
}
/// Default scripts place read-only small-data prefixes before writable data.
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
/// gold's `--section-ordering-file`: an input section a line names (exactly,
/// or else by the first glob that matches it) goes after the sections no
/// line names, in its output section, in the order of the lines.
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
    // `--symbol-ordering-file`: the sections defining the named symbols go first in their output section, in the order the file lists them;
    // everything else keeps the order it had, behind them.
    if !symbol_order.is_empty() && !relocatable && (!scripted || !plans.is_empty()) {
        let wanted = symbol_order_sections(diagnostics, files, resolution, lld, symbol_order, folded, warn_missing);
        place_ranked(&wanted, plans, files, deletions, &mut placements[..], &mut outsecs.secs, incremental)?;
        if lld && !scripted {
            bald_layout_bin_order::place_arrays(&wanted, files, deletions, placements, &mut outsecs.secs, incremental);
        }
    }
    Ok(())
}

/// Resolve an explicit prefix once, preserving aliases, locals, COMMON names
/// and the existing missing-symbol diagnostics.
pub fn symbol_order_sections(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef],
    resolution: &Resolution,
    lld: bool,
    symbol_order: &[Vec<u8>],
    folded: &FxHashMap<InputSectionId, InputSectionId>,
    warn_missing: bool,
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
        for (name, _) in symbol_order.iter().zip(&found).filter(|(_, found)| !**found) {
            diagnostics
                .warn(format_args!("symbol ordering file: no section defines `{}`", String::from_utf8_lossy(name)));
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
    // Call-graph ordering. The objects of a profiled build carry the measured call counts in `.llvm.call-graph-profile`; a build without a
    // profile can supply the same graph as text. Either way the hot chains are clustered and placed first, by the same pass the symbol ordering file uses.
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
        // With every profiled section explicitly ranked, clustering cannot
        // influence placement. A requested profile-order artifact still needs
        // the original clustering and is written before prefix composition.
        let covered = !prefix.is_empty()
            && print_order.is_none()
            && edges.iter().all(|edge| prefix_set.contains(&edge.from) && prefix_set.contains(&edge.to));
        if !edges.is_empty() && !covered {
            // Every edge can introduce at most two nodes. Validate that upper bound once; the interning closure can then construct compact
            // IDs without a branch for each newly discovered section.
            if edges.len() > u32::MAX as usize / 2 {
                return Err(bald_error::unsupported("call graph has too many edges for u32 node IDs"));
            }
            // Compact node space: the graph names a few thousand sections out of a link's hundreds of thousands.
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
    // `--reverse-sections` / `--shuffle-sections`: deliberately disturb the order of input sections inside their output section, which is how
    // a build finds code that depends on an order nothing promised. Runs before the link-order pass, whose sections have an order that IS
    // promised and is re-derived after this; the constructor arrays are left alone for the same reason — their order is a contract, not an accident.
    let sort =
        matches!(section_order, bald_args_elf::SectionOrder::SortByName | bald_args_elf::SectionOrder::SortByAlignment);
    if *section_order != bald_args_elf::SectionOrder::Input && !relocatable {
        // A script's own descriptions took `--sort-section` when parsed.
        if scripted && sort {
        } else if scripted {
            diagnostics.warn(format_args!(
                "--reverse-sections/--shuffle-sections: the script's order governs, leaving it alone"
            ));
        } else {
            // Sections whose order is a contract, not an accident: the constructor arrays, the unwind table, and — the one that turns
            // a shuffle into a crash rather than a finding — `.init` and `.fini`, which are not lists but a single function split across
            // the crt files, prologue in one and epilogue in another. The `.ctors`/`.dtors` left unfolded are crtbegin's list head and
            // crtend's terminator, which must stay first and last (as mold leaves them).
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
                    // Each rule moves only the sections it matches, among the places they hold.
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
                    // Stable, so equal keys keep their input order.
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
    // SHF_LINK_ORDER: the flag says this section's place in the output must follow the place of the section its sh_link names. That is how
    // `-fpatchable-function-entry` keeps its table parallel to the functions it describes: entry i of the table belongs to function i of the text,
    // and a consumer walks them together. bald's natural order — by file, then by section index — already agrees with the text in a plain link,
    // but ICF, a script's SORT_BY_*, or anything else that moves text apart would break the correspondence silently, so the order is made explicit
    // here. Every link without such a section skips the whole pass. A `-r` that gathers several files' tables into one output keeps them in step too.
    let mut link_order_targets: Vec<LinkOrderTarget> = Vec::new();
    if !link_order_inputs.is_empty() {
        // ClickHouse's XRay tables are 550k sections: look their placements
        // up in parallel, then group the compact result in order.
        let outputs: Vec<Option<OutputSectionId>> = link_order_inputs
            .par_iter()
            .map(|section| placements[section.file().index()][section.section().index()].out_sec.output_section())
            .collect();
        let mut by_out: FxHashMap<OutputSectionId, Vec<InputSectionId>> = FxHashMap::default();
        for (&section, output_section) in link_order_inputs.iter().zip(outputs) {
            // None: dropped, or folded into another section.
            if let Some(output_section) = output_section {
                by_out.entry(output_section).or_default().push(section);
            }
        }
        // How many sections landed in each of those output sections in
        // total: reordering is only safe if the link-order inputs are all of
        // them, which is how a compiler emits these but not something to
        // assume. One pass over the placements, and only for a link that has
        // such a section at all.
        // ClickHouse has millions of placements: count them per file in
        // parallel, into a dense slot per watched output section.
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
        // A script's inputs take their offsets only when its plans replay,
        // after this pass: until then a target's place is its plan position.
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
                // Mixed outputs are rare: keep the ordinary hot path's
                // compact recorded list, and gather all pieces only here.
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
            // Where the section this one describes ended up. A target that
            // was dropped sorts last, as ld leaves such an entry at the end
            // rather than dropping the description with it.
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
            // Probe mixed tables before allocating and sorting their keys.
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
            // Keys are unique (the section is last), so an unstable parallel
            // sort of precomputed keys gives the same order.
            let mut keyed: Vec<_> = contribs
                .par_iter()
                .map(|&section| {
                    let target = target_of(section);
                    (target.is_none(), target.unwrap_or((OutputSectionId::from_u32(0), 0)), section)
                })
                .collect();
            // GNU uses the first input target for sh_link; LLD uses the
            // first sorted piece. Mixed targets also need final ordering.
            let mut targets = keyed.iter().filter(|key| !key.0).map(|key| key.1.0);
            let target_sec = targets.next();
            let mixed = target_sec.is_some_and(|first| targets.any(|t| t != first));
            // ARM's unwind table is sorted by address once addresses are
            // known (`bald_arm_exidx`), whatever its name: describing code
            // in several output sections, it names the first, as lld does.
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
            // Replay must see the same order within every script wildcard.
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
            // `lay_out`, with each section's (cold) header read in parallel.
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
/// A seeded shuffle: the same seed gives the same link, so a program that
/// misbehaves under one can be relinked exactly. splitmix64 over (seed,
/// section, position): no state to thread, and deterministic per element.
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
