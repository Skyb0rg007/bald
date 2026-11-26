pub mod fallback;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_incr_model::{ObjectDetail, ObjectState, OutputState, Pinned, Resolved, SectionState};
use bald_pe_incr_record_types::Inputs;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_write_plan::{Def, NO_RVA, image_base::is_symbol as is_image_base};
use bald_pe_write_prepare::Prepared;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
pub fn record(inputs: &Inputs<'_, '_>) -> State<'static> {
    if inputs.objects.len() <= 16 {
        // Enter the pool once: the short parallel passes otherwise hand off
        // from the metadata thread to a worker separately for each table.
        rayon::join(|| record_inner(inputs), || ()).0
    } else {
        record_inner(inputs)
    }
}
fn record_inner(inputs: &Inputs<'_, '_>) -> State<'static> {
    let p = inputs.prepared;
    let observe = bald_pe_incr_refs::policy::invariants_and_roots;
    let invariants: Vec<_> = if inputs.objects.len() <= 16 {
        inputs.objects.iter().map(observe).collect()
    } else {
        inputs.objects.par_iter().map(observe).collect()
    };
    let public_boundary = invariants.iter().any(|row| row.public_boundary);
    let private_weak = invariants.iter().any(|row| row.private_weak);
    let outputs = p
        .outsecs
        .iter()
        .enumerate()
        .map(|(index, o)| {
            let hidden = p.merged.get(index).is_some_and(Option::is_some);
            // An output section no input filled is not in the image: it has
            // no address, so no room to place anything in.
            let reserve = p.reserves.get(index).filter(|_| o.rva != 0 && !hidden).map_or((0, 0), |r| (r.0, r.0 + r.1));
            OutputState {
                name: o.name.clone(),
                chars: o.chars,
                rva: if hidden { 0 } else { o.rva },
                file_off: if hidden { 0 } else { o.file_off },
                size: if o.rva == 0 || hidden { 0 } else { o.size },
                raw: if o.rva == 0 || hidden { 0 } else { o.raw_size() },
                reserve,
                cursor: reserve.0,
            }
        })
        .collect();
    // Bound each name's external users in `refs`; roots count as many.
    let refs = referenced(inputs);
    let used_by = |name: &[u8], member: bool| -> Users {
        let hash = fx(name);
        let start = refs.partition_point(|r| r.0 < hash);
        let users = refs[start..].iter().take_while(|r| r.0 == hash);
        let mut count = 0;
        for &(_, object) in users {
            if object == u32::MAX || (count == FEW && !member) {
                return (start as u32, MANY);
            }
            count += 1;
        }
        (start as u32, count)
    };
    let used = |name: &[u8]| used_by(name, false);
    // A local import's pointer (`State::local_imports`).
    let local_import = |name: &[u8], def: &Def| {
        name.starts_with(b"__imp_")
            && def.source().is_none()
            && (inputs.import_thunks.get::<[u8]>(name) != Some(&def.rva))
    };
    let member =
        |def: &Def| (def.source_object()).is_some_and(|o| inputs.objects.get(o).is_some_and(|o| o.name.ends_with(')')));
    type Named = (u128, Resolved, Users, Option<u32>);
    // Input definitions already carry their exact EXTERNAL source. Only
    // alias resolution can publish that source under another spelling.
    let direct = p.weak_aliases.is_empty() && p.directive_aliases.is_empty();
    let observed = std::sync::Mutex::new(Vec::new());
    let mut names: Vec<Named> =
        bald_pe_incr_root_record::observations::collect(inputs.definitions, &observed, |batch, (name, def)| {
            let source = def.source();
            if !direct || public_boundary || source.is_none() {
                batch.observe(inputs.objects, direct, name, *def);
            }
            let out = u32::try_from(def.out.index()).unwrap_or(u32::MAX);
            (
                name_key(name),
                Resolved::Defined { rva: def.rva, out },
                used_by(name, member(def) || local_import(name, def)),
                source.and_then(|(oi, si)| {
                    if direct {
                        return u32::try_from(oi).ok();
                    }
                    let object = inputs.objects.get(oi)?;
                    (object.symbols.get(si)?.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && object.symbol_name(object.symbols.get(si)?) == name)
                        .then(|| u32::try_from(oi).ok())
                        .flatten()
                }),
            )
        });
    names.extend(
        inputs.absolutes.iter().map(|(name, &value)| (name_key(name), inputs.absolute(name, value), used(name), None)),
    );
    names.extend(inputs.import_slots.iter().map(|(name, &rva)| {
        let name = [b"__imp_".as_slice(), name.as_slice()].concat();
        (name_key(name.as_slice()), Resolved::Address(rva), used_by(name.as_slice(), true), None)
    }));
    names.extend(
        inputs.import_thunks.iter().map(|(name, &rva)| {
            (name_key(name.as_slice()), Resolved::Address(rva), used_by(name.as_slice(), true), None)
        }),
    );
    let direct_names = names.len();
    // Follow the full resolver's definition/absolute/import precedence.
    let direct = |name: &[u8]| -> Option<Resolved> {
        if let Some(def) = inputs.definitions.get(name) {
            let out = u32::try_from(def.out.index()).unwrap_or(u32::MAX);
            return Some(Resolved::Defined { rva: def.rva, out });
        }
        if let Some(&value) = inputs.absolutes.get(name) {
            return Some(inputs.absolute(name, value));
        }
        if matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__") {
            return Some(Resolved::Address(0));
        }
        let text = name;
        text.strip_prefix(b"__imp_")
            .and_then(|import| inputs.import_slots.get(import))
            .or_else(|| inputs.import_thunks.get(text))
            .map(|&rva| Resolved::Address(rva))
    };
    for map in [&p.coff_weak_by_source, &p.alternate_by_source] {
        for (&from, &to) in map {
            let mut name = if is_image_base(from) { from } else { to };
            for _ in 0..=p.coff_weak_by_source.len() + p.alternate_by_source.len() {
                if let Some(resolved) = direct(name) {
                    names.push((name_key(from), resolved, used_by(from, true), None));
                    break;
                }
                match p.coff_weak_by_source.get(name).or_else(|| p.alternate_by_source.get(name)) {
                    Some(&next) => name = next,
                    None => break,
                }
            }
        }
    }
    // GNU ld pulls a member for a strong reference to a name only a weak
    // external's default defines; lld-link does not.
    let mut weak_defaults: Vec<u128> = if p.one_hop_alternates {
        Vec::new()
    } else {
        (p.coff_weak_by_source.keys())
            .filter(|&&from| {
                // Defined as the alias's default, not by a symbol of its own.
                !is_image_base(from)
                    && inputs.definitions.get(from).is_none_or(|def| {
                        def.source().is_none_or(|(o, s)| {
                            (inputs.objects.get(o)).is_none_or(|object| {
                                (object.symbols.get(s)).is_none_or(|sym| object.symbol_name(sym) != from)
                            })
                        })
                    })
            })
            .map(|from| name_key(from))
            .collect()
    };
    weak_defaults.sort_unstable();
    bald_pe_incr_weak_state::record::retain_defaults(inputs, &mut weak_defaults);
    // The first resolution of a name wins, in the full link's order.
    // Sort keys and ordinals to preserve precedence without moving payloads.
    let mut order: Vec<(u128, usize)> = names.iter().enumerate().map(|(index, entry)| (entry.0, index)).collect();
    order.par_sort_unstable();
    order.dedup_by_key(|entry| entry.0);
    let mut used = vec![0u64; order.len().div_ceil(64)];
    let mut referencers = Vec::new();
    let mut referencer_objects = Vec::new();
    let mut overflow = Vec::new();
    for (at, &(_, index)) in order.iter().enumerate() {
        let (start, count) = names[index].2;
        if count != 0 {
            used[at / 64] |= 1 << (at % 64);
        }
        if count == MANY {
            let start = start as usize;
            let hash = refs[start].0;
            let group = refs[start..].iter().take_while(|r| r.0 == hash);
            let objects: Vec<u32> = group.map(|r| r.1).collect();
            let rooted = objects.contains(&u32::MAX);
            overflow.push((at as u32, rooted, objects));
        }
        if count != 0 && count != MANY {
            referencers.push((at as u32, referencer_objects.len() as u32));
            let start = start as usize;
            referencer_objects.extend(refs[start..start + count as usize].iter().map(|r| r.1));
        }
    }
    let symtab_policy = bald_pe_incr_symbol_policy::record(
        inputs.symtab_policy,
        inputs.definitions,
        name_key,
        order
            .iter()
            .filter(|(_, index)| {
                *index < direct_names && matches!(names[*index].1, Resolved::Absolute(_) | Resolved::Address(_))
            })
            .map(|(key, _)| *key),
        inputs.objects.iter().flat_map(|object| {
            object
                .symbols
                .iter()
                .filter(|s| {
                    s.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE
                        && s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                })
                .map(move |s| name_key(object.symbol_name(s)))
        }),
    );
    let mut names =
        bald_pe_incr_names::Names::record(order.into_iter().map(|(key, index)| bald_pe_incr_names::Entry {
            key,
            resolved: names[index].1,
            owner: names[index].3,
        }));
    let hot: Vec<bool> = inputs.objects.iter().map(|object| inputs.hot.contains(&object.name)).collect();
    let registries = groups(inputs);
    let (mut ranges, ordered) = bald_pe_incr_ordered_record::record(inputs.objects, p, &hot, &registries);
    let objects: Vec<_> = inputs
        .objects
        .par_iter()
        .zip(ranges.par_iter_mut())
        .enumerate()
        .map(|(oi, (object, ranges))| {
            let invariants = &invariants[oi];
            ObjectState {
                name: object.name.clone(),
                digest: inputs.digests[oi],
                invariants: invariants.digest,
                private_weak: invariants.private_weak,
                discarded_comdats: bald_pe_incr_refs::policy::discarded_comdats_digest(
                    object,
                    &p.comdats[oi],
                    |si| p.placements[oi][si].discarded(),
                    |name| inputs.definitions.contains_key(name),
                ),
                has_directives: (0..object.sections.len()).any(|si| object.section_name_at(si) == b".drectve"),
                section_flags: bald_pe_incr_refs::policy::section_flags(
                    object
                        .sections
                        .iter()
                        .zip(&p.placements[oi])
                        .filter(|(_, place)| !place.dropped)
                        .map(|(s, place)| (place.out.index() as u32, s.characteristics)),
                ),
                detail: hot[oi].then(|| detail(inputs, oi, object)),
                ranges: if hot[oi] { Vec::new() } else { std::mem::take(ranges) },
            }
        })
        .collect();
    let pdata = p.out_index.get(b".pdata".as_slice()).map(|out| {
        let used = p
            .reserves
            .get(out.index())
            .filter(|reserve| reserve.1 != 0)
            .map_or(p.outsecs[out.index()].size, |reserve| reserve.0);
        (u32::try_from(out.index()).unwrap_or(u32::MAX), used)
    });
    let symbol_shapes = if inputs.symtab_policy.first().is_some_and(|flags| flags & 1 != 0) {
        inputs.objects.par_iter().map(bald_pe_incr_symbol_policy::symbol_shape).collect()
    } else {
        Vec::new()
    };
    let merges = merges(inputs);
    if !inputs.options.auto_import
        && let Some(session) = &inputs.options.replan
    {
        let _ = bald_pe_incr_absolute::record_common(
            session,
            inputs.options.incremental_generation,
            inputs.objects,
            &objects,
            p,
            inputs.options.allow_multiple_definition || inputs.options.force_multiple,
        );
    }
    let weak = private_weak.then(|| bald_pe_incr_weak_state::record::record(inputs, &objects)).flatten();
    let mut roots = bald_pe_incr_root_record::record(
        &bald_pe_incr_root_record::Inputs {
            prepared: inputs.prepared,
            weak: weak.as_ref(),
            definitions: inputs.definitions,
            objects: inputs.objects,
            names: &names,
            merges: &merges,
            absolutes: inputs.absolutes,
            import_slots: inputs.import_slots,
            import_thunks: inputs.import_thunks,
            entry: inputs.entry,
            image: inputs.image,
        },
        &observed.into_inner().unwrap(),
    );
    if weak.is_none()
        && let Some(order) = bald_pe_incr_selection_order::record(inputs, &objects, &mut names)
    {
        roots.roots.get_or_insert_with(Box::default).selection_order = Some(order);
    }
    State {
        binding_root: weak.as_ref().map_or([0; 16], |proof| proof.root),
        pseudo: None,
        ordered: (!ordered.bytes().is_empty()).then(|| Box::new(bald_pe_incr_ordered_state::Groups::new(ordered))),
        generation: inputs.options.incremental_generation,
        revision: inputs.options.incremental_generation,
        overflow_users: bald_pe_incr_dependencies::encode(overflow),
        symbol_shapes,
        symtab_policy,
        machine: inputs.options.machine,
        image_base: inputs.options.image_base,
        // A patch checks the output is this image: the state may outlive it.
        image_hash: bald_pe_incr_image::image::digest(inputs.image),
        code: inputs.code.clone(),
        outputs,
        guard: inputs.guard.clone().map(|mut guard| {
            for (name, oi) in inputs.guard_pending.iter().filter(|(name, _)| direct(name).is_none()) {
                guard.pending.entry(name_key(name)).or_default().push(*oi);
            }
            for users in guard.pending.values_mut() {
                users.sort_unstable();
                users.dedup();
            }
            if guard.active.cf() {
                guard.untyped = untyped(inputs);
            }
            Box::new(guard)
        }),
        tls_alignments: inputs.tls_alignments.to_vec(),
        dependent_load_flags: inputs.options.dependent_load_flags,
        fail_if_mismatch: Some({
            let mut pairs: Vec<(Vec<u8>, Vec<u8>)> = (inputs.objects.iter())
                .flat_map(|object| object.directive_values(b"failifmismatch"))
                .filter_map(|argument| {
                    let equal = argument.iter().position(|&byte| byte == b'=')?;
                    Some((argument[..equal].to_vec(), argument[equal + 1..].to_vec()))
                })
                .collect();
            pairs.sort_unstable();
            pairs.dedup();
            pairs
        }),
        // As the export writer decides it: then every new name is an export.
        exports_all: inputs.options.export_all_symbols
            || (inputs.options.auto_export_all
                && inputs.options.exports.is_empty()
                && (inputs.objects.iter()).all(|o| o.directive_values(b"export").next().is_none())),
        names,
        roots: roots.roots,
        added: roots.added.into_iter().map(bald_pe_incr_names::dynamic::Binding::direct).collect(),
        used,
        referencers,
        referencer_objects,
        in_patch: Default::default(),
        kept_aliases: kept_aliases(inputs),
        local_imports: local_imports(inputs),
        weak_defaults,
        missing_entry: (!inputs.entry.is_empty() && !inputs.definitions.contains_key(inputs.entry.as_bytes()))
            .then(|| name_key(inputs.entry.as_bytes())),
        chain_names: chain_names(inputs),
        exporters: exporters(inputs, &refs),
        // As `codeview_guid_and_digests` mixes them.
        guid_imports: bald_pe_guid_policy::records(inputs.guid_imports, inputs.options),
        guid_imports_updated: false,
        owners: Default::default(),
        placed_owners: Vec::new(),
        referenced: Vec::new(),
        archives: inputs.archives.to_vec(),
        indexes: inputs.indexes.to_vec(),
        updated_indexes: Vec::new(),
        importable: inputs.importable.clone(),
        objects,
        pdata,
        merges,
        groups: registries,
        modules: inputs.objects.len(),
        spare_used: 0,
        stand_ins: Vec::new(),
        moved: Default::default(),
        vacated: Vec::new(),
        rest_at: 0,
        rest_capacity: 0,
    }
}
/// Which names something other than their definer uses: any object's
/// undefined or weak reference, the entry point, exports, forced symbols
/// and aliases. Bit `i` is `names[i]`.
fn fx(name: &[u8]) -> u64 {
    use std::hash::BuildHasher;
    rustc_hash::FxBuildHasher.hash_one(name)
}
/// Where a name's users are in `referenced`'s list, and how many (or
/// `MANY`).
type Users = (u32, u32);
/// The most referrers recorded for a name, except an archive member's:
/// a patch that leaves those unreferenced must know it (`State::referencers`).
const FEW: u32 = 16;
const MANY: u32 = u32::MAX;
/// (hash (`fx`) of a name something refers to, referring object), sorted;
/// roots (entry point, exports, forced symbols, aliases) refer as object
/// `u32::MAX`. A collision only makes a name look more used.
fn referenced(inputs: &Inputs<'_, '_>) -> Vec<(u64, u32)> {
    let p = inputs.prepared;
    let mut keys: Vec<(u64, u32)> = inputs
        .objects
        .par_iter()
        .enumerate()
        .flat_map_iter(|(oi, object)| {
            let mut keys: Vec<(u64, u32)> = object
                .symbols
                .iter()
                .filter(|s| bald_pe_incr_refs::policy::refers(object, s))
                .map(|s| (fx(object.symbol_name(s)), oi as u32))
                .collect();
            keys.sort_unstable();
            keys.dedup();
            keys
        })
        .collect();
    let roots = p
        .forced_symbols
        .iter()
        .copied()
        .chain(p.export_requests.iter().flat_map(|e| [e.name.as_slice(), e.target.as_slice()]))
        .chain(p.directive_aliases.iter().chain(&p.weak_aliases).flat_map(|&(a, b)| [a, b]))
        .chain(p.alternate_by_source.iter().chain(&p.coff_weak_by_source).flat_map(|(&a, &b)| [a, b]))
        .chain([inputs.entry.as_bytes()]);
    keys.extend(roots.map(|name| (fx(name), u32::MAX)));
    // A local import's pointer (`__imp_X` the link made, not an import's
    // slot) holds X's address, which a patch does not rewrite: X stays put.
    keys.par_extend((inputs.definitions.par_iter()).filter_map(|(name, def)| {
        let target = name.strip_prefix(b"__imp_")?;
        (def.source().is_none()
            && (inputs.import_thunks.get::<[u8]>(name) != Some(&def.rva))
            && !(inputs.import_slots).contains_key(target))
        .then(|| (fx(target), u32::MAX))
    }));
    keys.par_sort_unstable();
    keys.dedup();
    keys
}
/// (object, name key), sorted, for each weak alias an object gives a name
/// the link resolved to another object, an archive member, all the same.
fn kept_aliases(inputs: &Inputs<'_, '_>) -> Vec<(u32, u128)> {
    let mut kept: Vec<(u32, u128)> = (inputs.objects.par_iter().enumerate())
        .flat_map_iter(|(oi, object)| {
            (0..object.symbols.len()).filter_map(move |index| {
                object.weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))?;
                let name = object.symbol_name(&object.symbols[index]);
                let definer = inputs.definitions.get(name)?.source_object()?;
                (definer != oi && inputs.objects.get(definer)?.name.ends_with(')'))
                    .then(|| (oi as u32, bald_pe_incr_state::state::name_key(name)))
            })
        })
        .collect();
    kept.sort_unstable();
    kept
}
/// `State::local_imports`: under lld-link, the objects referring to an
/// `__imp_X` the link made a pointer to its own X for, and each such name
/// (object `u32::MAX`).
fn local_imports(inputs: &Inputs<'_, '_>) -> Vec<(u128, u32)> {
    if !inputs.prepared.one_hop_alternates {
        return Vec::new();
    }
    let names: FxHashSet<&[u8]> = (inputs.definitions.par_iter())
        .filter(|(name, def)| {
            name.starts_with(b"__imp_")
                && def.source().is_none()
                && (inputs.import_thunks.get::<[u8]>(name) != Some(&def.rva))
                && !(inputs.import_slots).contains_key(&name[6..])
        })
        .map(|(name, _)| name)
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    // `u32::MAX - 1`: /IGNORE:4217, which warns of none.
    let marks: &[u32] = if inputs.ignore_local_imports { &[u32::MAX, u32::MAX - 1] } else { &[u32::MAX] };
    let mut out: Vec<(u128, u32)> = (names.iter()).flat_map(|n| marks.iter().map(|&m| (name_key(n), m))).collect();
    for (oi, object) in inputs.objects.iter().enumerate() {
        out.extend(
            (object.symbols.iter())
                .filter(|s| s.section_number == 0 && s.storage_class == IMAGE_SYM_CLASS_EXTERNAL)
                .map(|s| object.symbol_name(s))
                .filter(|name| names.contains(name))
                .map(|name| (name_key(name), oi as u32)),
        );
    }
    out.sort_unstable();
    out.dedup();
    out
}
/// `State::chain_names`: under lld-link, the alias sources another
/// `/ALTERNATENAME` names as its target and the names of the archive
/// members defining a target, and the objects mentioning them.
fn chain_names(inputs: &Inputs<'_, '_>) -> Vec<(u128, u32, u8)> {
    let key = bald_pe_incr_state::state::name_key;
    if !inputs.prepared.one_hop_alternates {
        return Vec::new();
    }
    let Ok(aliases) = bald_coff::alternate_names(inputs.objects) else {
        return Vec::new();
    };
    let sources: FxHashSet<&[u8]> = aliases.iter().map(|&(from, _)| from).collect();
    let mut names: FxHashSet<&[u8]> = (aliases.iter()).map(|&(_, to)| to).filter(|to| sources.contains(to)).collect();
    if names.is_empty() {
        return Vec::new();
    }
    // Whether an applied pair loads its target's member, and so makes
    // lld-link repeat its pass, depends on the references to every name
    // that member defines.
    let targets: FxHashSet<&[u8]> = aliases.iter().map(|&(_, to)| to).collect();
    for object in inputs.objects {
        if !(object.name.ends_with(')') && object.name.contains('(')) {
            continue;
        }
        let defines = (object.symbols.iter())
            .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0)
            .map(|s| object.symbol_name(s));
        if defines.clone().any(|name| targets.contains(name)) {
            names.extend(defines);
        }
    }
    let mut chain: Vec<(u128, u32, u8)> = names.iter().map(|n| (key(n), u32::MAX, 0)).collect();
    for (oi, object) in inputs.objects.iter().enumerate() {
        chain.extend(chain_bits(object, &names).map(|(n, bits)| (key(n), oi as u32, bits)));
    }
    chain.sort_unstable();
    chain
}
/// The external symbols of `object` among `names`, with bit 1 for a
/// reference and bit 2 for a definition.
fn chain_bits<'o>(object: &'o CoffObject<'_>, names: &FxHashSet<&[u8]>) -> impl Iterator<Item = (&'o [u8], u8)> {
    let mut bits: FxHashMap<&'o [u8], u8> = FxHashMap::default();
    for symbol in &object.symbols {
        let name = object.symbol_name(symbol);
        if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL && names.contains(name) {
            *bits.entry(name).or_default() |= if symbol.section_number > 0 { 2 } else { 1 };
        }
    }
    bits.into_iter()
}

/// Each archive member with export directives, the names it defines, and
/// the other objects that refer to them (`State::exporters`).
fn exporters(inputs: &Inputs<'_, '_>, refs: &[(u64, u32)]) -> Vec<bald_pe_incr_state::state::Exporter> {
    (inputs.objects.iter().enumerate())
        .filter(|(_, object)| object.name.ends_with(')') && object.directive_values(b"export").next().is_some())
        .map(|(oi, object)| {
            let names: Vec<&[u8]> = (object.symbols.iter())
                .filter(|s| s.storage_class == IMAGE_SYM_CLASS_EXTERNAL && s.section_number > 0)
                .map(|s| object.symbol_name(s))
                .collect();
            let mut users: Vec<u32> = (names.iter())
                .flat_map(|name| {
                    let hash = fx(name);
                    let start = refs.partition_point(|r| r.0 < hash);
                    refs[start..].iter().take_while(move |r| r.0 == hash)
                })
                .map(|r| r.1)
                .filter(|&user| user != u32::MAX && user as usize != oi)
                .collect();
            users.sort_unstable();
            users.dedup();
            let keys = names.into_iter().map(name_key).collect();
            (oi as u32, keys, Some(users))
        })
        .collect()
}

/// Section names a merge sent to an output section of another name.
fn merges(inputs: &Inputs<'_, '_>) -> Vec<(Vec<u8>, u32)> {
    let p = inputs.prepared;
    let merges: FxHashMap<&[u8], u32> = inputs
        .objects
        .par_iter()
        .zip(&p.placements)
        .fold(FxHashMap::default, |mut merges, (object, placements)| {
            for (si, placement) in placements.iter().enumerate() {
                if placement.dropped {
                    continue;
                }
                let name = object.section_name_at(si);
                let base = name.split(|&b| b == b'$').next().unwrap_or(name);
                if p.outsecs[placement.out.index()].name != base {
                    merges.entry(base).or_insert(placement.out.index() as u32);
                }
            }
            merges
        })
        .reduce(FxHashMap::default, |mut a, b| {
            for (name, out) in b {
                a.entry(name).or_insert(out);
            }
            a
        });
    let mut merges = merges;
    for (&name, &out) in &p.out_index {
        // Keep aliases even when their original input had no contribution:
        // an edit may materialize the empty .bss/.xdata for the first time.
        let mut out = out;
        while let Some(merged) = p.merged.get(out.index()).copied().flatten() {
            out = merged.target;
        }
        if p.outsecs[out.index()].name != name {
            merges.entry(name).or_insert(out.index() as u32);
        }
    }
    let mut merges: Vec<(Vec<u8>, u32)> = merges.into_iter().map(|(n, o)| (n.to_vec(), o)).collect();
    merges.sort_unstable();
    merges
}

/// Data groups placed under multiple names (`State::groups`).
fn groups(inputs: &Inputs<'_, '_>) -> Vec<Vec<u8>> {
    // Each group's first name, and whether another name joined it.
    type Seen<'a> = FxHashMap<&'a [u8], (&'a [u8], bool)>;
    fn join<'a>(seen: &mut Seen<'a>, group: &'a [u8], name: &'a [u8], joined: bool) {
        let entry = seen.entry(group).or_insert((name, false));
        entry.1 |= joined || entry.0 != name;
    }
    let p = inputs.prepared;
    let seen: Seen<'_> = inputs
        .objects
        .par_iter()
        .zip(&p.placements)
        .fold(Seen::default, |mut seen, (object, placements)| {
            for (si, placement) in placements.iter().enumerate() {
                if placement.dropped || object.sections[si].characteristics & IMAGE_SCN_CNT_CODE != 0 {
                    continue;
                }
                let name = object.section_name_at(si);
                if let Some(group) = bald_pe_incr_refs::policy::group_of(name) {
                    join(&mut seen, group, name, false);
                }
            }
            seen
        })
        .reduce(Seen::default, |mut a, b| {
            for (group, (name, joined)) in b {
                join(&mut a, group, name, joined);
            }
            a
        });
    let mut groups: Vec<Vec<u8>> =
        seen.into_iter().filter(|(_, (_, joined))| *joined).map(|(group, _)| group.to_vec()).collect();
    groups.sort_unstable();
    groups
}

/// `.pdata` sections: a patch sorts the image's exception table again, so
/// their records have no place an object keeps, and freeing one by its old
/// offset would wipe other objects' records.
fn exception_records(name: &[u8]) -> bool {
    name == b".pdata" || name.starts_with(b".pdata$") || name.starts_with(b".pdata.")
}

fn detail(inputs: &Inputs<'_, '_>, oi: usize, object: &CoffObject<'_>) -> ObjectDetail {
    let p = inputs.prepared;
    let keys = bald_pe_incr_model::keys::section_keys(object, &p.comdats[oi]);
    let mut sections = Vec::new();
    for (si, placement) in p.placements[oi].iter().enumerate() {
        if placement.dropped || placement.folded || exception_records(object.section_name_at(si)) {
            continue;
        }
        let header = &object.sections[si];
        sections.push(SectionState {
            key: keys[si].clone(),
            out: u32::try_from(placement.out.index()).unwrap_or(u32::MAX),
            off: placement.off,
            len: u64::from(header.size_of_raw_data),
            capacity: bald_pe_write_plan::incremental_slot(object, si),
        });
    }
    // External definitions this object is the source of, with the room a
    // jump would have at each: up to the next external in its section, or
    // the end of the section's slot. Data has none.
    let locals = &inputs.local_rvas[oi];
    let mut externals: Vec<(usize, u64, usize)> = Vec::new();
    for (i, symbol) in object.symbols.iter().enumerate() {
        if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL || symbol.section_number <= 0 {
            continue;
        }
        let name = object.symbol_name(symbol);
        if !inputs.definitions.get(name).is_some_and(|d| d.is_source(oi, i))
            || locals.get(i).is_none_or(|&rva| rva == NO_RVA)
        {
            continue;
        }
        externals.push((symbol.section_number as usize - 1, locals[i], i));
    }
    externals.sort_unstable_by_key(|e| (e.0, e.1));
    let pinned = externals
        .iter()
        .enumerate()
        .map(|(at, &(si, rva, i))| {
            let placement = p.placements[oi][si];
            let out = &p.outsecs[placement.out.index()];
            let code = object.sections[si].characteristics & IMAGE_SCN_CNT_CODE != 0;
            let slot_end = out.rva + placement.off + bald_pe_write_plan::incremental_slot(object, si);
            let next = externals.get(at + 1).filter(|next| next.0 == si).map_or(slot_end, |next| next.1);
            Pinned {
                key: name_key(object.symbol_name(&object.symbols[i])),
                rva,
                thunk_room: if code { next.min(slot_end).saturating_sub(rva) } else { 0 },
            }
        })
        .collect();
    ObjectDetail {
        sections,
        pinned,
        pdb_state: inputs.pdb_states.get(oi).map(|state| pdb_state(state)).unwrap_or_default(),
    }
}

/// A re-placing patch only compares a module's type records: keep their
/// digest.
fn pdb_state(state: &[u8]) -> Vec<u8> {
    bald_cache_codec::Cursor::new(state)
        .blob()
        .and_then(|raw| {
            let digest = bald_pdb_incremental_edits::edits::type_digest(raw);
            bald_pdb_incremental_state::state::advance_state(state, &digest)
        })
        .unwrap_or_default()
}

/// Give the objects recorded in detail their PDB modules' states, for a
/// state recorded alongside the PDB (with no `pdb_states`).
pub fn add_pdb_states(state: &mut State, pdb_states: &[Vec<u8>]) {
    for (object, pdb) in state.objects.iter_mut().zip(pdb_states) {
        if let Some(detail) = &mut object.detail {
            detail.pdb_state = pdb_state(pdb);
        }
    }
}

// A native data registry has an ordered-group proof even when several such
// namespaces share an output. Loader-owned tables and executable storage do
// not gain admission through this path.
fn ordered_registry(
    prepared: &Prepared<'_>,
    objects: &[CoffObject<'_>],
    name: &[u8],
    target: usize,
    owners: &[u32],
) -> bool {
    // Callback rows already carry an ordered proof even with one subsection;
    // the target may also hold ordinary data or reserved capacity.
    let crt = name == b".CRT" && prepared.outsecs[target].name == b".rdata";
    if matches!(name, b".idata" | b".didat" | b".edata" | b".00cfg" | b".pdata" | b".tls")
        || name == b".CRT" && !crt
        || prepared.outsecs[target].chars & IMAGE_SCN_MEM_EXECUTE != 0
    {
        return false;
    }
    // Per object with such a section (`owners`, in order): none outside the
    // registry, its first row's section, and whether another follows.
    let rows = owners.par_iter().map(|&owner| {
        let (object, placements) = (&objects[owner as usize], &prepared.placements[owner as usize]);
        let mut first: Option<(&[u8], bool)> = None;
        for (si, placement) in placements.iter().enumerate().filter(|(_, p)| !p.dropped && !p.folded) {
            let section = object.section_name_at(si);
            if bald_pe_write_plan::canonical(section) != name {
                continue;
            }
            if placement.out.index() != target
                || object.sections[si].characteristics & (IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE) != 0
                || if crt {
                    !section.starts_with(b".CRT$X")
                } else {
                    bald_pe_incr_refs::policy::group_of(section) != Some(name)
                }
            {
                return None;
            }
            let row = first.get_or_insert((section, false));
            row.1 |= row.0 != section;
        }
        Some(first)
    });
    let Some(rows) = rows.collect::<Option<Vec<_>>>() else { return false };
    let mut rows = rows.into_iter().flatten();
    rows.next().is_some_and(|(first, joined)| crt || joined || rows.any(|(other, joined)| joined || other != first))
}

/// Admit generated directories tracked by image coordinates, native ordered
/// registries, and special namespaces renamed into empty storage.
/// Input-owned loader directories stay guarded.
pub fn ordered_renames(prepared: &Prepared<'_>, objects: &[CoffObject<'_>], gnu_tables: bool) -> bool {
    let mut targets = std::collections::BTreeSet::new();
    // The inputs' canonical section names, gathered once: Debug links have
    // millions of sections, and each merge below would otherwise scan them.
    let names = std::cell::OnceCell::new();
    let names = || names.get_or_init(|| input_names(objects));
    for (source, merged) in prepared.merged.iter().enumerate() {
        let Some(merged) = merged else {
            continue;
        };
        let name = prepared.outsecs[source].name.as_slice();
        // These ordinary input aliases are already represented by the
        // recorder's contribution coordinates and `merges` table. Deferring
        // their placement must not disable the native proof that an eager
        // default merge produced (including the empty .bss every object has).
        let target = prepared.outsecs[merged.target.index()].name.as_slice();
        // So are the C runtime's guard pointers, which every MSVC-CRT image
        // merges; a patch never changes an object that contributes them.
        if (name == b".bss" && target == b".data")
            || (name == b".xdata" && target == b".rdata")
            || (name == b".00cfg" && target == b".rdata")
        {
            continue;
        }
        if !gnu_tables && target == b".rdata" && synthetic_runtime_list(prepared, names(), source, name) {
            continue;
        }
        // GNU's default runtime lists retain fixed geometry through the input
        // invariant checks; their sentinels remain outside input-owned slots.
        // GNU CRT shape changes require script-symbol replay; the ordered
        // proof rejects those edits while retaining ordinary body patches.
        if gnu_tables
            && prepared.outsecs[merged.target.index()].name == b".rdata"
            && (name == b".CRT"
                || prepared.ctor_list_out.is_some_and(|id| id.index() == source)
                || prepared.dtor_list_out.is_some_and(|id| id.index() == source))
        {
            continue;
        }
        // Image-coordinate proofs cover generated tables without input storage.
        if matches!(name, b".idata" | b".didat" | b".edata") && !names().contains_key(name) {
            continue;
        }
        // Ordinary contributions already keep canonical output coordinates,
        // including zero storage following a transitive .data -> .rdata merge.
        if matches!((name, target), (b".rdata", b".text") | (b".data", b".rdata") | (b".bss", b".rdata")) {
            continue;
        }
        if names()
            .get(name)
            .is_some_and(|owners| ordered_registry(prepared, objects, name, merged.target.index(), owners))
        {
            continue;
        }
        if !matches!(name, b".tls" | b".CRT")
            || prepared.original_size(merged.target) != 0
            || !targets.insert(merged.target.index())
        {
            return false;
        }
        if prepared.placements.par_iter().enumerate().any(|(owner, placements)| {
            placements.iter().enumerate().any(|(si, placement)| {
                !placement.dropped
                    && placement.out == merged.target
                    && bald_pe_write_plan::canonical(objects[owner].section_name_at(si)) != name
            })
        }) {
            return false;
        }
    }
    true
}

/// Every input section's canonical name, kept or not, with the objects
/// that have a section of that name, in order.
fn input_names<'a>(objects: &'a [CoffObject<'a>]) -> rustc_hash::FxHashMap<&'a [u8], Vec<u32>> {
    let mut names = (objects.par_iter().enumerate())
        .fold(rustc_hash::FxHashMap::<&[u8], Vec<u32>>::default, |mut names, (oi, object)| {
            for si in 0..object.sections.len() {
                let owners = names.entry(bald_pe_write_plan::canonical(object.section_name_at(si))).or_default();
                if owners.last() != Some(&(oi as u32)) {
                    owners.push(oi as u32);
                }
            }
            names
        })
        .reduce(rustc_hash::FxHashMap::default, |mut a, b| {
            for (name, owners) in b {
                a.entry(name).or_default().extend(owners);
            }
            a
        });
    names.par_iter_mut().for_each(|(_, owners)| owners.sort_unstable());
    names
}

/// MinGW's generated [-1, 0] arrays have no input-owned entries to replay.
fn synthetic_runtime_list(
    prepared: &Prepared<'_>,
    names: &rustc_hash::FxHashMap<&[u8], Vec<u32>>,
    source: usize,
    name: &[u8],
) -> bool {
    if !matches!(name, b".ctors" | b".dtors") {
        return false;
    }
    let size = if prepared.i386 { 8 } else { 16 };
    if ![prepared.ctor_list_out, prepared.dtor_list_out]
        .into_iter()
        .flatten()
        .any(|id| id.index() == source && prepared.original_size(id) == size)
    {
        return false;
    }
    names.keys().all(|&input| {
        input != name
            && input != &name[..name.len() - 1]
            && !input.strip_prefix(name).is_some_and(|suffix| suffix.starts_with(b"."))
    })
}

/// The name keys of the definitions in executable sections that are not an
/// input's COFF function (`Guard::untyped`).
fn untyped(inputs: &Inputs<'_, '_>) -> Vec<u128> {
    let mut keys: Vec<u128> = (inputs.definitions.par_iter())
        .filter(|(_, def)| {
            inputs.prepared.outsecs[def.out.index()].chars & IMAGE_SCN_MEM_EXECUTE != 0
                && !def.source().is_some_and(|(object, symbol)| {
                    (inputs.objects.get(object))
                        .and_then(|object| object.symbols.get(symbol))
                        .is_some_and(|symbol| symbol.sym_type & 0x30 == 0x20)
                })
        })
        .map(|(name, _)| name_key(name))
        .collect();
    keys.sort_unstable();
    keys.dedup();
    keys
}
