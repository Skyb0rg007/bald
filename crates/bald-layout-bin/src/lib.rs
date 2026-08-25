//! Layout phase 1: bin input sections into output sections, deduplicate
//! SHF_MERGE fragments, allocate common symbols in .bss, merge program
//! property notes, and reserve the build-id note. Produces the placements
//! every later phase keys on.

#[cfg(test)]
use std::hash::Hasher;

use anyhow::Result;
use rustc_hash::FxHashMap;
#[cfg(test)]
use rustc_hash::FxHasher;

use bald_elf::*;
use bald_input_types::FileRef;
use bald_layout_bin_attrs::{
    is_and_property, is_or_property, merge_riscv_attributes, parse_gnu_properties,
};
pub use bald_layout_bin_classify::{PreClass, classify_all};
pub use bald_layout_bin_core::bin_core;
use bald_layout_bin_merge_core::*;
use bald_layout_bin_merge_dedup::{PreDedup, record_and_dedup};
pub use bald_layout_bin_merge_dedup::{Prescanned, prescan_merge, prescan_merge_pipelined};
use bald_layout_bin_merge_finish::{MergeDedupContext, finish_merge_dedup};
pub use bald_layout_bin_merge_scan::MergePipeline;
use bald_layout_bin_merge_scan::scan_merge_sections_dispatch;
#[cfg(test)]
use bald_layout_bin_merge_scan::scan_merge_string_hash;
use bald_layout_bin_names::init_priority;
pub use bald_layout_bin_names::{incremental_slot, link_warnings};
#[cfg(test)]
use bald_layout_bin_names::{output_name, output_name_from};
use bald_layout_bin_order::{cgsort, collect_call_graph, place_first, write_symbol_order};
pub use bald_layout_bin_script::replay_script_section;
use bald_layout_bin_script::splitmix64;
pub use bald_layout_bin_types::{Bin, BinCore, PreLayout};
use bald_layout_types::*;
use bald_resolve::{Definition, Resolution};

pub fn bin_sections(
    files: &[FileRef],
    resolution: &Resolution,
    discarded: &[Option<Vec<bool>>],
    opts: &Options,
    deletions: &Deletions,
    pre: Option<PreClass>,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Bin> {
    let core = bin_core(files, discarded, opts, deletions, pre, None)?;
    bin_finish(files, resolution, opts, deletions, core, merge_roots)
}

/// The serial tail of binning, callable concurrently with the relocation
/// scan (see BinCore).
pub fn bin_finish(
    files: &[FileRef],
    resolution: &Resolution,
    opts: &Options,
    deletions: &Deletions,
    core: BinCore,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Bin> {
    finish_bin(files, resolution, opts, deletions, core, merge_roots)
}

fn finish_bin(
    files: &[FileRef],
    resolution: &Resolution,
    opts: &Options,
    deletions: &Deletions,
    core: BinCore,
    merge_roots: Option<&[MergeRoot]>,
) -> Result<Bin> {
    let BinCore {
        mut outsecs,
        mut placements,
        mut script_plans,
        merge_inputs,
        property_inputs,
        riscv_attribute_inputs,
        priority_inputs,
        link_order_inputs,
        stack_exec,
        has_eh_frame,
        prescanned,
    } = core;
    let relocatable = opts.relocatable;
    let build_id = opts.build_id.clone();
    let fdbg = std::env::var_os("BALD_BIN_STATS").is_some();
    let mut ft0 = std::time::Instant::now();
    let mut fmark = |what: &str| {
        if fdbg {
            let now = std::time::Instant::now();
            eprintln!("fin.{what}: {:.3} ms", (now - ft0).as_secs_f64() * 1e3);
            ft0 = now;
        }
    };

    // Constructor/destructor priority (GNU ld's SORT_BY_INIT_PRIORITY). Input
    // sections `.init_array.<N>` / `.fini_array.<N>` must be laid out by their
    // numeric suffix ascending, with the unsuffixed `.init_array`/`.fini_array`
    // (default priority) last. The main loop concatenated them in input order;
    // re-sort those two output sections here so a constructor(101) in a later
    // object still runs before a constructor(200) in an earlier one.
    // At most two output sections are priority-sorted, and most links have
    // neither. Classification records their few contributors while it already
    // has each input name hot; do not rediscover them here by walking all 245k
    // placements in a mold self-link.
    // Not in a relocatable link: there the priority sections keep their own
    // names for the final link to sort, so nothing was recorded here — and
    // this pass ends by ASSIGNING the section size from what it recorded, so
    // running it with an empty contribution list zeroed a `.init_array` whose
    // relocations were still emitted, and the runtime called a destructor
    // where a constructor belonged.
    let targets: Vec<u32> = (0..outsecs.len() as u32)
        .filter(|&i| {
            let n = outsecs[i as usize].name;
            // Under a script, `KEEP(*(SORT_BY_NAME(.init_array.*)))` — or its
            // absence — is the answer; this implicit sort would fight it and
            // would resize the section from a contributor list the script's
            // own routing never filled.
            !relocatable && opts.script.is_none() && (n == b".init_array" || n == b".fini_array")
        })
        .collect();
    if !targets.is_empty() {
        // There is at most one `.init_array` and one `.fini_array` output
        // section (get_sec interns by name), so the per-placement test is two
        // scalar compares held in registers. A `targets.iter().position()`
        // here cost +0.7% instructions on the mold self-link — more than the
        // second scan it removed — because the iterator and its bounds check
        // run 245k times while the compare it replaced was one instruction.
        let mut per_target: Vec<Vec<(u32, u32, u32)>> = vec![Vec::new(); targets.len()];
        // With one target both slots hold it: an unused slot must NOT be
        // u32::MAX, which is the DROPPED sentinel a placement can legitimately
        // carry — that collision indexed outsecs[u32::MAX] and panicked on
        // every link with exactly one of the two arrays.
        let t0 = targets[0];
        let t1 = targets.get(1).copied().unwrap_or(t0);
        debug_assert!(
            targets.len() <= 2,
            "priority-sorted output sections: {}",
            targets.len()
        );
        for &(fi, shndx) in &priority_inputs {
            let os = placements[fi as usize][shndx as usize].out_sec;
            if os != t0 && os != t1 {
                continue;
            }
            let t = if os == t0 { 0 } else { 1 };
            let obj = &files[fi as usize];
            let inm = obj.section_name(&obj.sections[shndx as usize]);
            let oname = outsecs[os as usize].name;
            per_target[t].push((fi, shndx, init_priority(inm, oname)));
        }
        for (t, &out_idx) in targets.iter().enumerate() {
            let mut contribs = std::mem::take(&mut per_target[t]);
            // Stable by construction: ties (same priority) keep command-line /
            // section order via the (prio, file, shndx) key.
            contribs.sort_by_key(|&(fi, shndx, prio)| (prio, fi, shndx));
            let mut size = 0u64;
            for &(fi, shndx, _) in &contribs {
                let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
                let sec_size = sec_size - deletions.total(fi, shndx);
                size = align_up(size, a);
                placements[fi as usize][shndx as usize].offset = size;
                size += sec_size;
            }
            outsecs[out_idx as usize].size = size;
        }
    }

    // --- `--symbol-ordering-file`: the sections defining the named symbols
    // go first in their output section, in the order the file lists them.
    // That is how a profile-driven build puts the hot functions next to each
    // other; everything else keeps the order it had, behind them. A link
    // without the flag tests one `is_empty` and moves on.
    if !opts.symbol_order.is_empty() && !relocatable && opts.script.is_none() {
        // Symbol -> the section that defines it, in the file's order.
        let mut wanted: Vec<(u32, u32)> = Vec::with_capacity(opts.symbol_order.len());
        let mut missing = 0usize;
        for name in &opts.symbol_order {
            let placed = resolution.lookup(name).and_then(|g| match g.def {
                bald_resolve::Definition::Section(r) => {
                    let shndx = files[r.file as usize].sym_real_shndx(r.sym as usize)?;
                    Some((r.file, shndx))
                }
                _ => None,
            });
            match placed {
                Some(p) if !wanted.contains(&p) => wanted.push(p),
                Some(_) => {}
                None => {
                    missing += 1;
                    if opts.warn_symbol_ordering {
                        bald_args_diagnostics::warn(format_args!(
                            "symbol ordering file: no section defines `{}`",
                            String::from_utf8_lossy(name)
                        ));
                    }
                }
            }
        }
        let _ = missing;
        place_first(
            &wanted,
            files,
            deletions,
            &mut placements[..],
            &mut outsecs.secs,
        );
    }

    // --- Call-graph ordering. The objects of a profiled build carry the
    // measured call counts in `.llvm.call-graph-profile`; a build without a
    // profile can supply the same graph as text. Either way the hot chains
    // are clustered and placed first, by the same pass the symbol ordering
    // file uses.
    let any_profile = opts.call_graph_profile_sort && files.iter().any(|f| f.has_cg_profile);
    if (any_profile || !opts.call_graph_order.is_empty()) && !relocatable && opts.script.is_none() {
        let edges = collect_call_graph(files, resolution, opts, &placements);
        if !edges.is_empty() {
            // Compact node space: the graph names a few thousand sections
            // out of a link's hundreds of thousands.
            let mut index: FxHashMap<(u32, u32), u32> = FxHashMap::default();
            let mut nodes: Vec<(u32, u32)> = Vec::new();
            let mut sizes: Vec<u64> = Vec::new();
            let mut node_of = |sec: (u32, u32), index: &mut FxHashMap<(u32, u32), u32>| -> u32 {
                *index.entry(sec).or_insert_with(|| {
                    nodes.push(sec);
                    let (size, _) = files[sec.0 as usize].section_geometry(sec.1 as usize);
                    sizes.push(size);
                    (nodes.len() - 1) as u32
                })
            };
            let mut graph: Vec<cgsort::Edge> = Vec::with_capacity(edges.len());
            for (from, to, weight) in &edges {
                let from = node_of(*from, &mut index);
                let to = node_of(*to, &mut index);
                graph.push(cgsort::Edge {
                    from,
                    to,
                    weight: *weight,
                });
            }
            let order: Vec<(u32, u32)> = cgsort::sort(&sizes, &graph)
                .into_iter()
                .map(|n| nodes[n as usize])
                .collect();
            if let Some(path) = &opts.print_symbol_order {
                write_symbol_order(path, &order, files, resolution)?;
            }
            place_first(
                &order,
                files,
                deletions,
                &mut placements[..],
                &mut outsecs.secs,
            );
        }
    }

    // --- `--reverse-sections` / `--shuffle-sections`: deliberately disturb
    // the order of input sections inside their output section, which is how
    // a build finds code that depends on an order nothing promised. Runs
    // before the link-order pass, whose sections have an order that IS
    // promised and is re-derived after this; the constructor arrays are left
    // alone for the same reason — their order is a contract, not an
    // accident.
    if opts.section_order != bald_args_types::SectionOrder::Input && !relocatable {
        if opts.script.is_some() {
            bald_args_diagnostics::warn(format_args!(
                "--reverse-sections/--shuffle-sections: the script's order governs, leaving it alone"
            ));
        } else {
            // Sections whose order is a contract, not an accident: the
            // constructor arrays, the unwind table, and — the one that turns
            // a shuffle into a crash rather than a finding — `.init` and
            // `.fini`, which are not lists but a single function split across
            // the crt files, prologue in one and epilogue in another.
            let fixed = |name: &[u8]| {
                matches!(
                    name,
                    b".init_array"
                        | b".fini_array"
                        | b".preinit_array"
                        | b".eh_frame"
                        | b".init"
                        | b".fini"
                )
            };
            let mut members: FxHashMap<u32, Vec<(u64, u32, u32)>> = FxHashMap::default();
            for (fi, file) in placements.iter().enumerate() {
                for (shndx, p) in file.iter().enumerate() {
                    if p.out_sec < MERGE_SEC && !fixed(outsecs[p.out_sec as usize].name) {
                        members.entry(p.out_sec).or_default().push((
                            p.offset,
                            fi as u32,
                            shndx as u32,
                        ));
                    }
                }
            }
            let mut secs: Vec<u32> = members.keys().copied().collect();
            secs.sort_unstable();
            for out_idx in secs {
                let mut list = members.remove(&out_idx).unwrap();
                list.sort_unstable();
                match opts.section_order {
                    bald_args_types::SectionOrder::Reverse => list.reverse(),
                    // A seeded shuffle: the same seed gives the same link, so
                    // a program that misbehaves under one can be relinked
                    // exactly. splitmix64 over (seed, section, position) —
                    // no state to thread, and deterministic per element.
                    bald_args_types::SectionOrder::Shuffle(seed) => {
                        let n = list.len();
                        for i in (1..n).rev() {
                            let j = (splitmix64(
                                seed ^ ((out_idx as u64) << 32) ^ (i as u64).wrapping_mul(0x9E37),
                            ) % (i as u64 + 1)) as usize;
                            list.swap(i, j);
                        }
                    }
                    bald_args_types::SectionOrder::Input => {}
                }
                let mut size = 0u64;
                for &(_, fi, shndx) in &list {
                    let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
                    let sec_size = sec_size - deletions.total(fi, shndx);
                    size = align_up(size, a);
                    placements[fi as usize][shndx as usize].offset = size;
                    size += sec_size;
                }
                outsecs[out_idx as usize].size = size;
            }
        }
    }

    // --- SHF_LINK_ORDER: the flag says this section's place in the output
    // must follow the place of the section its sh_link names. That is how
    // `-fpatchable-function-entry` keeps its table parallel to the functions
    // it describes: entry i of the table belongs to function i of the text,
    // and a consumer walks them together. bald's natural order — by file,
    // then by section index — already agrees with the text in a plain link,
    // but ICF, a script's SORT_BY_*, or anything else that moves text apart
    // would break the correspondence silently, so the order is made explicit
    // here. Every link without such a section skips the whole pass.
    let mut link_order_targets: Vec<(u32, u32)> = Vec::new();
    if !link_order_inputs.is_empty() && !relocatable {
        let mut by_out: FxHashMap<u32, Vec<(u32, u32)>> = FxHashMap::default();
        for &(fi, shndx) in &link_order_inputs {
            let p = &placements[fi as usize][shndx as usize];
            if p.out_sec >= MERGE_SEC {
                continue; // dropped, or folded into another section
            }
            by_out.entry(p.out_sec).or_default().push((fi, shndx));
        }
        // How many sections landed in each of those output sections in
        // total: reordering is only safe if the link-order inputs are all of
        // them, which is how a compiler emits these but not something to
        // assume. One pass over the placements, and only for a link that has
        // such a section at all.
        let mut total: FxHashMap<u32, usize> = by_out.keys().map(|&k| (k, 0usize)).collect();
        for file in placements.iter() {
            for p in file.iter() {
                if let Some(n) = total.get_mut(&p.out_sec) {
                    *n += 1;
                }
            }
        }
        let mut outs: Vec<u32> = by_out.keys().copied().collect();
        outs.sort_unstable();
        for out_idx in outs {
            let mut contribs = by_out.remove(&out_idx).unwrap();
            let name = String::from_utf8_lossy(outsecs[out_idx as usize].name).into_owned();
            if total[&out_idx] != contribs.len() {
                bald_args_diagnostics::warn(format_args!(
                    "{name}: mixes SHF_LINK_ORDER sections with ordinary ones; \
                     leaving the input order alone"
                ));
                continue;
            }
            // Where the section this one describes ended up. A target that
            // was dropped sorts last, as ld leaves such an entry at the end
            // rather than dropping the description with it.
            let target_of = |fi: u32, shndx: u32| -> Option<(u32, u64)> {
                let obj = &files[fi as usize];
                let link = obj.sections[shndx as usize].sh_link as usize;
                let p = placements[fi as usize].get(link)?;
                (p.out_sec < MERGE_SEC).then_some((p.out_sec, p.offset))
            };
            // All of them must describe sections in ONE output section, or
            // the single sh_link the header carries would be a lie.
            let mut target_sec = None;
            let mut mixed = false;
            for &(fi, shndx) in &contribs {
                if let Some((t, _)) = target_of(fi, shndx) {
                    match target_sec {
                        None => target_sec = Some(t),
                        Some(prev) if prev != t => mixed = true,
                        _ => {}
                    }
                }
            }
            if mixed {
                bald_args_diagnostics::warn(format_args!(
                    "{name}: its SHF_LINK_ORDER sections point into several output sections"
                ));
            } else if let Some(t) = target_sec {
                link_order_targets.push((out_idx, t));
            }
            contribs.sort_by_key(|&(fi, shndx)| {
                (
                    target_of(fi, shndx).unwrap_or((u32::MAX, u64::MAX)),
                    fi,
                    shndx,
                )
            });
            let mut size = 0u64;
            for &(fi, shndx) in &contribs {
                let (sec_size, a) = files[fi as usize].section_geometry(shndx as usize);
                let sec_size = sec_size - deletions.total(fi, shndx);
                size = align_up(size, a);
                placements[fi as usize][shndx as usize].offset = size;
                size += sec_size;
            }
            outsecs[out_idx as usize].size = size;
        }
    }

    fmark("ctor_sort");
    // --- SHF_MERGE dedup: split each mergeable section into fragments
    // (NUL-terminated strings or fixed-size records), keep one copy of each
    // distinct fragment, and record per-input-section offset maps for symbol
    // and relocation remapping. Sequential and in command-line order, so
    // output offsets are deterministic.
    let mut merge: Vec<FragMap> = Vec::with_capacity(merge_inputs.len());
    let many_merge_frags;
    let merge_writes;
    {
        // Phase 1+2b: the scan and the content-keyed dedup, normally already
        // done off the critical path (during resolve on non-gc links, during
        // the gc mark on gc links); the serial classify path runs them here.
        let pd: PreDedup = match prescanned {
            Some(pd) => pd,
            None => {
                let scanned = scan_merge_sections_dispatch(files, &merge_inputs)?;
                record_and_dedup(files, &merge_inputs, scanned)
            }
        };
        fmark("merge_scan+dedup");
        let context = MergeDedupContext {
            files,
            resolution,
            options: opts,
            merge_inputs: &merge_inputs,
            merge_roots,
        };
        (many_merge_frags, merge_writes) = match pd {
            PreDedup::Small(pd) => finish_merge_dedup::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
                pd,
                context,
                &mut outsecs,
                &mut placements,
                &mut merge,
                &mut fmark,
            )?,
            PreDedup::Large(pd) => finish_merge_dedup::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                pd,
                context,
                &mut outsecs,
                &mut placements,
                &mut merge,
                &mut fmark,
            )?,
        };
    }

    // --- Allocate common symbols in .bss.
    let mut common_offsets: Vec<(u32, u64)> = Vec::new(); // (global idx, offset in .bss)
    // -r keeps commons tentative (SHN_COMMON in the output symtab); the
    // final link allocates them.
    let has_commons = (!relocatable || opts.force_common)
        && resolution
            .globals
            .iter()
            .any(|g| matches!(g.def, Definition::Common { .. }));
    let mut common_sec = None;
    if has_commons {
        // `*(COMMON)` in a script names the section commons belong to; the
        // built-in answer is `.bss`.
        let cname = match opts.script.and_then(|sc| sc.common_place()) {
            Some(bald_script::Place::Into { name, .. }) => name,
            _ => b".bss",
        };
        let bss = outsecs.get_sec(cname, SHF_ALLOC | SHF_WRITE, SHT_NOBITS);
        common_sec = Some(bss);
        // In a script-planned section the commons are a block the replay
        // reserves: their offsets are relative to it, and rebased once the
        // section's body has been laid out at a real address.
        if let Some(plan) = script_plans.iter_mut().find(|p| p.out_sec == bss) {
            let mut size = 0u64;
            let mut align = 1u64;
            for (gidx, g) in resolution.globals.iter().enumerate() {
                if let Definition::Common {
                    size: csize,
                    align: calign,
                } = g.def
                {
                    align = align.max(calign);
                    size = align_up(size, calign);
                    common_offsets.push((gidx as u32, size));
                    size += csize;
                }
            }
            outsecs[bss as usize].align = outsecs[bss as usize].align.max(align);
            plan.items.push(ScriptItem::Commons { align, size });
        } else {
            for (gidx, g) in resolution.globals.iter().enumerate() {
                if let Definition::Common { size, align } = g.def {
                    let osec = &mut outsecs[bss as usize];
                    osec.align = osec.align.max(align);
                    osec.size = align_up(osec.size, align);
                    common_offsets.push((gidx as u32, osec.size));
                    osec.size += size;
                }
            }
        }
    }

    // `.riscv.attributes` is a nested, length-delimited format. Raw
    // concatenation is invalid, and keeping the first input understates the
    // ISA required by later objects, so rebuild one file-scope superset.
    let (riscv_attributes, riscv_attributes_sec) = if riscv_attribute_inputs.is_empty() {
        (None, None)
    } else {
        let attributes = merge_riscv_attributes(files, &riscv_attribute_inputs)?;
        let sec = outsecs.get_sec(b".riscv.attributes", 0, SHT_RISCV_ATTRIBUTES);
        let osec = &mut outsecs[sec as usize];
        osec.align = 1;
        osec.size = attributes.len() as u64;
        (Some(attributes), Some(sec))
    };

    // --- Merged program properties (.note.gnu.property + PT_GNU_PROPERTY).
    // Feature bits like CET's IBT/SHSTK are guarantees about every byte of
    // code in the image, so AND-class properties survive only when *every*
    // input object supplies them; OR-class (ISA needed/used) accumulate.
    let gnu_properties: Vec<(u32, u32)> = {
        // (value, distinct-file count, last file counted) per AND property.
        let mut and_props: FxHashMap<u32, (u32, usize, u32)> = FxHashMap::default();
        let mut or_props: FxHashMap<u32, u32> = FxHashMap::default();
        for &(fi, shndx) in &property_inputs {
            let data = files[fi as usize].section_bytes(shndx as usize)?;
            for (pr_type, value) in parse_gnu_properties(data) {
                if is_and_property(pr_type) {
                    let e = and_props.entry(pr_type).or_insert((u32::MAX, 0, u32::MAX));
                    e.0 &= value;
                    if e.2 != fi {
                        e.1 += 1;
                        e.2 = fi;
                    }
                } else if is_or_property(pr_type) {
                    *or_props.entry(pr_type).or_insert(0) |= value;
                }
            }
        }
        let mut props: Vec<(u32, u32)> = and_props
            .into_iter()
            // An object without the property contributes all-zeroes; only
            // properties present in every input object survive the AND.
            .filter(|&(_, (v, n, _))| n == files.len() && v != 0)
            .map(|(t, (v, ..))| (t, v))
            .chain(or_props.into_iter().filter(|&(_, v)| v != 0))
            .collect();
        props.sort_unstable(); // the gABI requires ascending pr_type order
        props
    };
    let gnu_property_sec = if gnu_properties.is_empty() {
        None
    } else {
        let s = outsecs.get_sec(b".note.gnu.property", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 8;
        // namesz/descsz/type + "GNU\0" + 16 bytes per 4-byte property.
        osec.size = 16 + gnu_properties.len() as u64 * 16;
        Some(s)
    };

    // --- Build-ID note: fixed-size synthetic note whose descriptor is
    // filled with a content hash after the output is written.
    let build_id_sec = if let Some(bid) = &build_id {
        let s = outsecs.get_sec(b".note.gnu.build-id", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 4;
        // namesz(4) descsz(4) type(4) + "GNU\0"(4) + the descriptor, whose
        // reserved space is 4-byte aligned per the ELF note format.
        osec.size = 16 + align_up(bid.len() as u64, 4);
        Some(s)
    } else {
        None
    };

    // --- Package metadata: the distribution's JSON, verbatim, in the note
    // a crash handler reads out of the core dump.
    let package_note_sec = opts.package_metadata.as_ref().map(|json| {
        let s = outsecs.get_sec(b".note.package", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 4;
        // namesz/descsz/type + "FDO\0" + the JSON with its terminator.
        osec.size = 16 + align_up(json.len() as u64 + 1, 4);
        s
    });

    // --- Android's memory-tagging note: four bytes telling the loader which
    // mode to run this program in, and whether to tag the heap and stack.
    let memtag_note_sec = opts.memtag_mode.map(|_| {
        let s = outsecs.get_sec(b".note.android.memtag", SHF_ALLOC, SHT_NOTE);
        let osec = &mut outsecs[s as usize];
        osec.align = 4;
        // namesz/descsz/type + "Android\0" + the four-byte descriptor.
        osec.size = 12 + 8 + 4;
        s
    });

    // Replay every script section once here, at offset zero: an INSERT
    // script keeps exactly these offsets (the ordinary layout aligns the
    // section itself), and a replacing script re-runs the same replay
    // against the address it hands out.
    let mut script_dots = Vec::new();
    let mut script_data = Vec::new();
    let mut script_fills = Vec::new();
    for plan in &script_plans {
        let mut out = replay_script_section(plan, 0, &mut placements, None);
        let osec = &mut outsecs[plan.out_sec as usize];
        osec.size = out.size;
        if let Some(base) = out.commons_base {
            for (_, off) in common_offsets.iter_mut() {
                *off += base;
            }
        }
        script_dots.append(&mut out.dots);
        script_data.append(&mut out.data);
        if !osec.is_nobits() {
            script_fills.append(&mut out.fills);
        }
    }

    fmark("commons+props");
    Ok(Bin {
        outsecs,
        placements,
        script_plans,
        merge,
        merge_inputs,
        merge_writes,
        many_merge_frags,
        common_offsets,
        common_sec,
        link_order_targets,
        script_dots,
        script_data,
        script_fills,
        gnu_properties,
        gnu_property_sec,
        riscv_attributes,
        riscv_attributes_sec,
        build_id_sec,
        package_note_sec,
        memtag_note_sec,
        stack_exec,
        has_eh_frame,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_name_dispatch_preserves_prefix_rules() {
        let cases: &[(&[u8], &[u8])] = &[
            (b".text", b".text"),
            (b".text.hot", b".text"),
            (b".tbss.foo", b".tbss"),
            (b".tdata.foo", b".tdata"),
            (b".data.rel.ro", b".data.rel.ro"),
            (b".data.rel.ro.local", b".data.rel.ro"),
            (b".data.foo", b".data"),
            (b".rodata.str1.1", b".rodata"),
            (b".bss.foo", b".bss"),
            (b".init_array.101", b".init_array"),
            (b".fini_array.101", b".fini_array"),
            (b".gcc_except_table.foo", b".gcc_except_table"),
            (b".ldata.foo", b".ldata"),
            (b".lrodata.foo", b".lrodata"),
            (b".lbss.foo", b".lbss"),
            (b".gnu.linkonce.t.foo", b".text"),
            (b".gnu.linkonce.wi.foo", b".debug_info"),
            (b".debug_info", b".debug_info"),
            (b".textual", b".textual"),
            (b"", b""),
        ];
        for &(input, expected) in cases {
            assert_eq!(output_name(input), expected, "{input:?}");
        }

        assert_eq!(
            output_name_from("ordinary.o", b".ctors.101"),
            b".init_array"
        );
        assert_eq!(
            output_name_from("ordinary.o", b".dtors.101"),
            b".fini_array"
        );
        assert_eq!(output_name_from("crtbegin.o", b".ctors"), b".ctors");
        assert_eq!(output_name_from("lib.a(crtendS.o)", b".dtors"), b".dtors");
    }

    #[test]
    fn long_merge_equality_covers_full_range() {
        for len in 32..=512 {
            let original: Vec<u8> = (0..len).map(|i| (i * 37 + len * 11) as u8).collect();
            let mut other = original.clone();
            // SAFETY: both allocations contain exactly `len` readable bytes.
            assert!(unsafe { long_merge_fragment_equal(original.as_ptr(), other.as_ptr(), len) });
            for pos in [0, len / 2, len - 1] {
                other[pos] ^= 1;
                // SAFETY: both allocations contain exactly `len` readable bytes.
                assert!(!unsafe {
                    long_merge_fragment_equal(original.as_ptr(), other.as_ptr(), len)
                });
                other[pos] ^= 1;
            }
        }
    }

    #[test]
    fn fused_merge_string_scan_matches_fxhasher() {
        for len in 1..=1024 {
            let mut data: Vec<u8> = (0..len)
                .map(|i| ((i * 37 + len * 11) % 255 + 1) as u8)
                .collect();
            data[len - 1] = 0;
            data.extend((0..65).map(|i| (i % 255 + 1) as u8));
            data.push(0);

            let (got_len, got_hash) = scan_merge_string_hash(&data);
            let mut expected = FxHasher::default();
            expected.write(&data[..len]);
            assert_eq!(got_len, len, "length {len}");
            assert_eq!(got_hash, expected.finish(), "length {len}");
        }
    }
}
