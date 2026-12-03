use bald_macho_atoms::{Folds, IcfMode};
use bald_macho_ids::AtomId;
use bald_macho_input::MachoObject;
use bald_macho_names::{NameTable, ObjectNames};
use bald_symbol_pattern::bytes::BytePattern;
pub struct Plan {
    pub folds: Folds,
    pub live: Option<bald_macho_live_state::LiveSections>,
}
#[derive(Clone, Copy)]
pub struct AtomOptions<'a> {
    pub icf: IcfMode,
    /// Exported targets may be rebound by dyld even when defined strongly.
    pub flat_namespace: bool,
    pub dead_strip: bool,
    pub entry: Option<&'a str>,
    pub static_executable: bool,
    pub init: Option<&'a str>,
    pub aliases: &'a [(String, String)],
    pub explicit_alias_roots: &'a [String],
    /// `-why_live`: symbols to report the reference chains of.
    pub why_live: &'a [String],
    /// `-u`: names dead stripping keeps.
    pub undefined: &'a [String],
    pub exported: Option<&'a [BytePattern]>,
    pub unexported: Option<&'a [BytePattern]>,
    /// `-order_file` given: symbols are placed one by one.
    pub ordered: bool,
    /// `--incremental`: every symbol gets its own atom, and so its own
    /// slot, so that a patch moves only what changed.
    pub incremental: bool,
    /// `--deduplicate-strings` / `--no-deduplicate-strings`, when given:
    /// identical C strings fold even without atoms otherwise, or never.
    pub deduplicate_strings: Option<bool>,
    pub separate_cstring_literals: bool,
    pub routing: &'a bald_macho_section_renames::Routing<'a>,
}
/// What atom splitting yields before names are known: the literal folds,
/// and for dead stripping the unwind edges. Both only read the split atoms.
pub struct Split {
    pub literal_folds: Folds,
    pub unwind_edges: Option<bald_macho_live::UnwindEdges>,
}
/// Split atoms when ICF or dead stripping wants them.
pub fn split(opts: AtomOptions<'_>, objects: &mut [MachoObject]) -> Split {
    // A thunk island follows its calling atom. Split oversized ARM64 code
    // at symbols so early branches can reach that island, even without GC
    // or ICF. Match the planner's 1/8 branch-range safety margin.
    let large_arm64 = objects.iter().any(|object| {
        object.cputype == bald_macho_types::CPU_TYPE_ARM64
            && object.flags & bald_macho_types::MH_SUBSECTIONS_VIA_SYMBOLS != 0
            && object
                .sections
                .iter()
                .any(|section| bald_macho_atoms::splittable(section) && section.size >= (1 << 27) - (1 << 24))
    });
    // Without dead stripping, only weak functions need atoms: to coalesce
    // their copies, and for deduplication to fold them.
    if !opts.dead_strip
        && !opts.ordered
        && !opts.incremental
        && !matches!(opts.icf, IcfMode::All | IcfMode::Safe)
        && opts.deduplicate_strings != Some(true)
        && !large_arm64
    {
        let candidates = if opts.deduplicate_strings == Some(false) {
            bald_macho_atoms::split_weak_functions(objects, opts.icf == IcfMode::Deduplicate, false);
            Vec::new()
        } else {
            bald_macho_atoms::split_weak_functions_and_shared_strings(objects, opts.icf == IcfMode::Deduplicate)
        };
        bald_macho_eh_prune::implicit::explicit_frame_pointers(objects);
        return Split {
            literal_folds: if opts.deduplicate_strings == Some(false) {
                Folds::default()
            } else {
                let candidates = Some(candidates.as_slice());
                bald_macho_literal_fold::fold_literals_routed(
                    objects,
                    opts.separate_cstring_literals,
                    opts.routing,
                    candidates,
                )
            },
            unwind_edges: None,
        };
    }
    if matches!(opts.icf, IcfMode::All | IcfMode::Safe)
        && !opts.dead_strip
        && !opts.ordered
        && !opts.incremental
        && !large_arm64
    {
        bald_macho_atoms::split_icf_atoms(objects);
    } else {
        bald_macho_atoms::split_atoms(objects);
    }
    bald_macho_eh_prune::implicit::explicit_frame_pointers(objects);
    let objects: &[MachoObject] = objects;
    let (literal_folds, unwind_edges) = rayon::join(
        || {
            if opts.deduplicate_strings == Some(false) {
                Folds::default()
            } else {
                bald_macho_literal_fold::fold_literals_routed(
                    objects,
                    opts.separate_cstring_literals,
                    opts.routing,
                    None,
                )
            }
        },
        || opts.dead_strip.then(|| bald_macho_live::unwind_edges(objects)),
    );
    Split { literal_folds, unwind_edges }
}
pub fn plan(
    opts: AtomOptions<'_>,
    objects: &mut [MachoObject],
    split: Split,
    dylib: bool,
    names: &NameTable,
    object_names: &ObjectNames,
) -> Plan {
    // Folding and liveness read the same atoms and neither needs the
    // other, so they run together; folds are reconciled with liveness after.
    let objects_view: &[MachoObject] = objects;
    // Weak-copy coalescing reads the atoms too, and only liveness needs it
    // before the join, so it runs beside code folding.
    let (mut folds, (weak_folds, live)) = rayon::join(
        || {
            let mut folds = if opts.icf.folds_code() {
                bald_macho_icf::compute(objects_view, opts.icf, object_names, opts.flat_namespace)
            } else {
                Folds::default()
            };
            // Keep the larger allocation: string-heavy links already have
            // a complete map, often with no code folds to merge into it.
            let mut literals = split.literal_folds;
            if folds.len() < literals.len() {
                literals.extend(folds);
                literals
            } else {
                for (atom, representative) in literals {
                    folds.entry(atom).or_insert(representative);
                }
                folds
            }
        },
        || {
            let weak_folds = bald_macho_coalesce::weak_folds(objects_view, names, object_names);
            let live = match split.unwind_edges {
                Some(mut edges) => {
                    edges.add_representatives(&weak_folds);
                    let entries = opts
                        .entry
                        .map(|entry| bald_macho_core::entry_candidates(entry, opts.static_executable))
                        .unwrap_or_default();
                    let mut roots: Vec<&[u8]> = entries.iter().map(|entry| entry.as_bytes()).collect();
                    if let Some(init) = opts.init {
                        roots.push(init.as_bytes());
                    }
                    roots.extend(opts.undefined.iter().chain(opts.explicit_alias_roots).map(|name| name.as_bytes()));
                    // Explicit exports root executable definitions too. Export
                    // lists localize the other dylib definitions, which may die.
                    let listed = opts.exported.is_some() || opts.unexported.is_some();
                    let policy = bald_macho_link_synthetics::common::IndexedVisibility::new(
                        opts.exported,
                        opts.unexported,
                        None,
                    );
                    let exported = |name: &[u8]| policy.is_exported(name);
                    let globals = bald_macho_live::roots::Globals {
                        all: dylib && !listed,
                        exported: if listed && (dylib || opts.exported.is_some()) { Some(&exported) } else { None },
                    };
                    Some(bald_macho_live::compute_rooted(
                        objects_view,
                        &roots,
                        globals,
                        (names, object_names),
                        edges,
                        !opts.why_live.is_empty(),
                        opts.aliases,
                    ))
                }
                None if !opts.dead_strip => {
                    bald_macho_coalesce::coalesce_with_aliases(objects_view, names, object_names, opts.aliases)
                }
                None => None,
            };
            (weak_folds, live)
        },
    );
    if let Some(live) = &live
        && !opts.why_live.is_empty()
    {
        eprint!("{}", bald_macho_why_live::report(objects, live, opts.why_live));
    }
    if live.is_some() || !weak_folds.is_empty() {
        bald_macho_coalesce::rehome_folds(&mut folds, live.as_ref(), &weak_folds);
        // ICF only shares storage for live atoms. A dead function must not
        // acquire its live representative's placement and exported names.
        // Weak-copy redirects are added below and retain their own policy.
        if opts.dead_strip
            && let Some(live) = &live
        {
            folds.retain(|&atom, _| live.get(atom) != Some(false));
        }
        bald_macho_eh_prune::prune_eh_frame(objects, |atom| {
            live.as_ref().is_none_or(|live| live.get(atom).unwrap_or(true))
                && weak_folds.binary_search_by_key(&atom, |&(from, _)| from).is_err()
        });
    }
    // Coalescing preserves selected bodies even when a local alias reached a loser.
    // Apply after ICF rehoming so a selected weak copy cannot become its loser.
    for (atom, mut representative) in weak_folds {
        while let Some(&target) = folds.get(&representative) {
            representative = target;
        }
        folds.insert(atom, representative);
    }
    // Every live alias inherits its representative's placement. Retain the
    // strongest alignment even when the more aligned atom was folded away.
    // Do this after rehoming so a discarded representative cannot lose it.
    // String deduplication folds most C strings, so the folds are scanned
    // on all threads for the few that raise an alignment.
    let raised: Vec<(AtomId, u32)> = {
        use rayon::prelude::*;
        let objects: &[MachoObject] = objects;
        let align = |atom: AtomId| objects[atom.object().index()].sections[atom.section().index()].align_pow2;
        (folds.par_iter())
            .filter(|&(&atom, _)| live.as_ref().is_none_or(|live| live.get(atom) != Some(false)))
            .filter_map(|(&atom, &representative)| {
                let align = align(atom);
                (align > 0
                    && align
                        > objects[representative.object().index()].sections[representative.section().index()]
                            .align_pow2)
                    .then_some((representative, align))
            })
            .collect()
    };
    // A raised representative that is itself folded would pass the raise
    // on in an order the scan cannot see: then go one by one, as before.
    if raised.iter().any(|(representative, _)| folds.contains_key(representative)) {
        for (&atom, &representative) in &folds {
            if live.as_ref().is_some_and(|live| live.get(atom) == Some(false)) {
                continue;
            }
            raise(objects, representative, objects[atom.object().index()].sections[atom.section().index()].align_pow2);
        }
    } else {
        for (representative, align) in raised {
            raise(objects, representative, align);
        }
    }
    Plan { folds, live }
}

fn raise(objects: &mut [MachoObject], atom: AtomId, align: u32) {
    let kept = &mut objects[atom.object().index()].sections[atom.section().index()];
    if align > kept.align_pow2 {
        kept.align_pow2 = align;
    }
}
