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
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub icf: IcfMode,
    /// Exported targets may be rebound by dyld even when defined strongly.
    pub flat_namespace: bool,
    pub dead_strip: bool,
    pub entry: Option<&'a str>,
    pub static_executable: bool,
    pub init: Option<&'a str>,
    pub aliases: &'a [(String, String)],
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
            && object.sections.iter().any(|section| {
                bald_macho_atoms::splittable(section) && section.size >= (1 << 27) - (1 << 24)
            })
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
        bald_macho_atoms::split_weak_functions(
            objects,
            opts.icf == IcfMode::Deduplicate,
            opts.deduplicate_strings != Some(false),
        );
        bald_macho_eh_prune::implicit::explicit_frame_pointers(objects);
        return Split {
            literal_folds: if opts.deduplicate_strings == Some(false) {
                Folds::default()
            } else {
                bald_macho_literal_fold::fold_literals(objects)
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
    Split {
        literal_folds: if opts.deduplicate_strings == Some(false) {
            Folds::default()
        } else {
            bald_macho_literal_fold::fold_literals(objects)
        },
        unwind_edges: opts
            .dead_strip
            .then(|| bald_macho_live::unwind_edges(objects)),
    }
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
    let (mut folds, live) = rayon::join(
        || {
            let mut folds = if opts.icf.folds_code() {
                bald_macho_icf::compute_reusing(
                    objects_view,
                    opts.icf,
                    object_names,
                    opts.flat_namespace,
                    opts.reuse,
                )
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
        || match split.unwind_edges {
            Some(edges) => {
                let entries = opts
                    .entry
                    .map(|entry| bald_macho_core::entry_candidates(entry, opts.static_executable))
                    .unwrap_or_default();
                let mut roots: Vec<&[u8]> = entries.iter().map(|entry| entry.as_bytes()).collect();
                if let Some(init) = opts.init {
                    roots.push(init.as_bytes());
                }
                roots.extend(opts.undefined.iter().map(|name| name.as_bytes()));
                // Explicit exports root executable definitions too. Export
                // lists localize the other dylib definitions, which may die.
                let listed = opts.exported.is_some() || opts.unexported.is_some();
                let exported = |name: &[u8]| {
                    bald_macho_link_synthetics::common::is_exported(
                        name,
                        opts.exported,
                        opts.unexported,
                    )
                };
                let globals = bald_macho_live::roots::Globals {
                    all: dylib && !listed,
                    exported: if listed && (dylib || opts.exported.is_some()) {
                        Some(&exported)
                    } else {
                        None
                    },
                };
                roots.extend(opts.aliases.iter().filter_map(|(_, alias)| {
                    (globals.all || globals.exported.is_some_and(|keep| keep(alias.as_bytes())))
                        .then_some(alias.as_bytes())
                }));
                let build = || {
                    bald_macho_live::compute_reusing(
                        objects_view,
                        &roots,
                        globals,
                        (names, object_names),
                        edges,
                        !opts.why_live.is_empty(),
                        opts.reuse,
                        opts.aliases,
                    )
                };
                // A cold link has no retained graph to prove. In particular,
                // do not hash all symbols and relocations just to discard the key.
                let Some(reuse) = opts.reuse else {
                    return Some(build());
                };
                // The graph key already proves every definition. Key the
                // export policy rather than formatting all expanded names.
                let policy = format!(
                    "{roots:?}|{dylib}|{:?}|{:?}|{}|{}|{:?}",
                    opts.exported,
                    opts.unexported,
                    !opts.why_live.is_empty(),
                    names.len(),
                    opts.aliases
                );
                let key = bald_macho_graph_key::key(objects_view, policy.as_bytes(), false);
                let shape: Vec<_> = objects_view
                    .iter()
                    .map(|object| object.sections.len())
                    .collect();
                Some(bald_macho_live_state::LiveSections::retained(
                    Some(reuse),
                    key,
                    &shape,
                    names.len(),
                    build,
                ))
            }
            None if !opts.dead_strip => {
                bald_macho_coalesce::coalesce_weak_copies(objects_view, names, object_names)
            }
            None => None,
        },
    );
    if let Some(live) = &live {
        if !opts.why_live.is_empty() {
            eprint!(
                "{}",
                bald_macho_why_live::report(objects, live, opts.why_live)
            );
        }
        bald_macho_eh_prune::prune_eh_frame(objects, |atom| live.get(atom).unwrap_or(true));
        rehome_folds(&mut folds, live);
    }
    // Every live alias inherits its representative's placement. Retain the
    // strongest alignment even when the more aligned atom was folded away.
    // Do this after rehoming so a discarded representative cannot lose it.
    for (&atom, &representative) in &folds {
        if live
            .as_ref()
            .is_some_and(|live| live.get(atom) == Some(false))
        {
            continue;
        }
        let align = objects[atom.object().index()].sections[atom.section().index()].align_pow2;
        if align == 0 {
            continue;
        }
        let kept = &mut objects[representative.object().index()].sections
            [representative.section().index()];
        if align > kept.align_pow2 {
            kept.align_pow2 = align;
        }
    }
    Plan { folds, live }
}

/// A folded atom is placed wherever its representative is, so a class
/// whose representative is not live (a discarded weak copy, or a dead
/// stripped atom) needs a live member to stand in for it, or every live
/// member would be left without an address.
fn rehome_folds(folds: &mut Folds, live: &bald_macho_live_state::LiveSections) {
    let is_live = |atom: AtomId| live.get(atom).unwrap_or(true);
    let mut classes: rustc_hash::FxHashMap<AtomId, Vec<AtomId>> = Default::default();
    for (&atom, &representative) in folds.iter() {
        if !is_live(representative) {
            classes.entry(representative).or_default().push(atom);
        }
    }
    for (representative, mut members) in classes {
        members.sort_unstable();
        let Some(&stand_in) = members.iter().find(|&&atom| is_live(atom)) else {
            continue;
        };
        folds.remove(&stand_in);
        folds.insert(representative, stand_in);
        for atom in members {
            if atom != stand_in {
                folds.insert(atom, stand_in);
            }
        }
    }
}
