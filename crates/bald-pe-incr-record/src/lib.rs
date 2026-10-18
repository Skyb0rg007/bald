//! Record the re-placing patch's state at the end of a full incremental link.
pub mod fallback;
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_CNT_CODE, IMAGE_SCN_CNT_UNINITIALIZED_DATA, IMAGE_SYM_CLASS_EXTERNAL,
};
use bald_pe_incr_refs::policy::fixed_position;
use bald_pe_incr_state::state::{
    FIXED_RUN, ObjectDetail, ObjectState, OutputState, Pinned, Resolved, SectionState, State,
    name_key,
};
use bald_pe_write_plan::{Def, NO_RVA};
use bald_pe_write_prepare::Prepared;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

/// A section's identity across edits of its object: its name, then its
/// COMDAT leader, its associative parent's identity, or its ordinal among
/// the object's other sections of that name.
pub fn section_keys(
    object: &CoffObject<'_>,
    comdats: &[Option<bald_pe_comdat::Comdat<'_>>],
) -> Vec<Vec<u8>> {
    use bald_pe_comdat::Comdat;
    let mut ordinals: FxHashMap<&[u8], usize> = FxHashMap::default();
    let mut keys: Vec<Vec<u8>> = (0..object.sections.len())
        .map(|si| {
            let name = object.section_name_at(si);
            let mut key = name.to_vec();
            match comdats.get(si).copied().flatten() {
                // Only a COMDAT another object may share is marked one; one
                // with no duplicates is a plain definition by another name.
                Some(Comdat::Leader {
                    key: leader,
                    selection,
                }) => {
                    if selection == bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES {
                        key.extend_from_slice(b"\0u\0");
                    } else {
                        key.extend_from_slice(b"\0c\0");
                    }
                    key.extend_from_slice(leader);
                }
                Some(Comdat::Associative { .. }) => {}
                _ => {
                    let ordinal = ordinals.entry(name).or_default();
                    key.extend_from_slice(format!("\0#{ordinal}").as_bytes());
                    *ordinal += 1;
                }
            }
            key
        })
        .collect();
    for si in 0..keys.len() {
        if let Some(Some(Comdat::Associative { parent })) = comdats.get(si) {
            let parent = keys[parent.index()].clone();
            keys[si].extend_from_slice(b"\0a\0");
            keys[si].extend_from_slice(&parent);
        }
    }
    // A COMDAT's key holds its long leader name: keep a hash of it, with
    // the mark that says it is one.
    for key in &mut keys {
        for mark in [b"\0c\0", b"\0u\0"] {
            if key.windows(3).any(|w| w == mark) {
                let hash = twox_hash::XxHash3_128::oneshot(key).to_le_bytes();
                *key = [mark.as_slice(), &hash].concat();
                break;
            }
        }
    }
    keys
}

pub struct Inputs<'r, 'a> {
    pub symtab_policy: &'r [u8],
    pub objects: &'r [CoffObject<'a>],
    pub code: &'r bald_pe_incr_refs::CodeReferences,
    pub prepared: &'r Prepared<'a>,
    pub definitions: &'r bald_pe_names::names::NameMap<'a, Def>,
    pub absolutes: &'r FxHashMap<&'a [u8], u64>,
    pub local_rvas: &'r [Vec<u64>],
    pub import_slots: &'r FxHashMap<String, u64>,
    pub import_thunks: &'r FxHashMap<String, u64>,
    pub hot: &'r FxHashSet<String>,
    pub archives: &'r [(String, [u8; 16])],
    pub indexes: &'r [bald_pe_write_plan::ArchiveIndex],
    pub importable: &'r bald_pe_write_plan::Importable,
    pub digests: &'r [[u8; 16]],
    /// Per object, its PDB type-merge state, if recorded.
    pub pdb_states: &'r [Vec<u8>],
    pub machine: u16,
    pub image_base: u64,
    pub image: &'r [u8],
    /// The entry point's name.
    pub entry: &'r str,
    /// `/IGNORE:4217`: no local import warns.
    pub ignore_local_imports: bool,
    /// The short imports a hashed CodeView GUID mixes, if it is one.
    pub guid_imports: Option<&'r [bald_coff_archive::ShortImport]>,
}

pub fn record(inputs: &Inputs<'_, '_>) -> State {
    if inputs.objects.len() <= 16
        && (inputs.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386
            || inputs.definitions.len() <= 256)
    {
        // Enter the pool once: the short parallel passes otherwise hand off
        // from the metadata thread to a worker separately for each table.
        rayon::join(|| record_inner(inputs), || ()).0
    } else {
        record_inner(inputs)
    }
}
fn record_inner(inputs: &Inputs<'_, '_>) -> State {
    let p = inputs.prepared;
    let outputs = p
        .outsecs
        .iter()
        .enumerate()
        .map(|(index, o)| {
            // An output section no input filled is not in the image: it has
            // no address, so no room to place anything in.
            let reserve = p
                .reserves
                .get(index)
                .filter(|_| o.rva != 0)
                .map_or((0, 0), |r| (r.0, r.0 + r.1));
            OutputState {
                name: o.name.clone(),
                chars: o.chars,
                rva: o.rva,
                file_off: o.file_off,
                size: if o.rva == 0 { 0 } else { o.size },
                reserve,
                cursor: reserve.0,
            }
        })
        .collect();
    // Each name with what uses it other than its definer: the objects that
    // refer to it, up to sixteen (all of them for an archive member's
    // name or an import), or many (roots count as many), as a range of `refs`.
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
    let local_import =
        |name: &[u8], def: &Def| name.starts_with(b"__imp_") && def.source().is_none();
    let member = |def: &Def| {
        (def.source_object())
            .is_some_and(|o| inputs.objects.get(o).is_some_and(|o| o.name.ends_with(')')))
    };
    let mut names: Vec<(u128, Resolved, Users)> = inputs
        .definitions
        .par_iter()
        .map(|(name, def)| {
            let out = u32::try_from(def.out.index()).unwrap_or(u32::MAX);
            (
                name_key(name),
                Resolved::Defined { rva: def.rva, out },
                used_by(name, member(def) || local_import(name, def)),
            )
        })
        .collect();
    names.extend(
        inputs
            .absolutes
            .iter()
            .map(|(name, &value)| (name_key(name), Resolved::Absolute(value), used(name))),
    );
    names.extend(inputs.import_slots.iter().map(|(name, &rva)| {
        let name = format!("__imp_{name}");
        (
            name_key(name.as_bytes()),
            Resolved::Address(rva),
            used_by(name.as_bytes(), true),
        )
    }));
    names.extend(inputs.import_thunks.iter().map(|(name, &rva)| {
        (
            name_key(name.as_bytes()),
            Resolved::Address(rva),
            used_by(name.as_bytes(), true),
        )
    }));
    let direct_names = names.len();
    // Aliases resolve as the full link resolved them, ahead of time: each
    // step tries definitions, absolutes, then import slots and thunks.
    let direct = |name: &[u8]| -> Option<Resolved> {
        if let Some(def) = inputs.definitions.get(name) {
            let out = u32::try_from(def.out.index()).unwrap_or(u32::MAX);
            return Some(Resolved::Defined { rva: def.rva, out });
        }
        if let Some(&value) = inputs.absolutes.get(name) {
            return Some(Resolved::Absolute(value));
        }
        if matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__") {
            return Some(Resolved::Address(0));
        }
        let text = std::str::from_utf8(name).ok()?;
        match text.strip_prefix("__imp_") {
            Some(import) => inputs
                .import_slots
                .get(import)
                .map(|&rva| Resolved::Address(rva)),
            None => inputs
                .import_thunks
                .get(text)
                .map(|&rva| Resolved::Address(rva)),
        }
    };
    for map in [&p.coff_weak_by_source, &p.alternate_by_source] {
        for (&from, &to) in map {
            let mut name = to;
            for _ in 0..=p.coff_weak_by_source.len() + p.alternate_by_source.len() {
                if let Some(resolved) = direct(name) {
                    names.push((name_key(from), resolved, (0, MANY)));
                    break;
                }
                match p
                    .coff_weak_by_source
                    .get(name)
                    .or_else(|| p.alternate_by_source.get(name))
                {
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
                inputs.definitions.get(from).is_none_or(|def| {
                    def.source().is_none_or(|(o, s)| {
                        (inputs.objects.get(o)).is_none_or(|object| {
                            (object.symbols.get(s))
                                .is_none_or(|sym| object.symbol_name(sym) != from)
                        })
                    })
                })
            })
            .map(|from| name_key(from))
            .collect()
    };
    weak_defaults.sort_unstable();
    // The first resolution of a name wins, in the full link's order.
    // Sort keys and ordinals to preserve precedence without moving payloads.
    let mut order: Vec<(u128, usize)> = names
        .iter()
        .enumerate()
        .map(|(index, entry)| (entry.0, index))
        .collect();
    order.par_sort_unstable();
    order.dedup_by_key(|entry| entry.0);
    let mut used = vec![0u64; order.len().div_ceil(64)];
    let mut referencers = Vec::new();
    let mut referencer_objects = Vec::new();
    for (at, &(_, index)) in order.iter().enumerate() {
        let (start, count) = names[index].2;
        if count != 0 {
            used[at / 64] |= 1 << (at % 64);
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
                *index < direct_names
                    && matches!(
                        names[*index].1,
                        Resolved::Absolute(_) | Resolved::Address(_)
                    )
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
    let names: Vec<(u128, Resolved)> = order
        .into_iter()
        .map(|(key, index)| (key, names[index].1))
        .collect();
    let hot: Vec<bool> = inputs
        .objects
        .iter()
        .map(|object| inputs.hot.contains(&object.name))
        .collect();
    let mut ranges = runs(inputs, &hot);
    let objects = inputs
        .objects
        .par_iter()
        .zip(ranges.par_iter_mut())
        .enumerate()
        .map(|(oi, (object, ranges))| ObjectState {
            name: object.name.clone(),
            digest: inputs.digests[oi],
            invariants: bald_pe_incr_refs::policy::invariants_digest(object),
            has_directives: (0..object.sections.len())
                .any(|si| object.section_name_at(si) == b".drectve"),
            section_flags: bald_pe_incr_refs::policy::section_flags(
                object
                    .sections
                    .iter()
                    .zip(&p.placements[oi])
                    .filter(|(_, place)| !place.dropped)
                    .map(|(s, place)| (place.out.index() as u32, s.characteristics)),
            ),
            detail: hot[oi].then(|| detail(inputs, oi, object)),
            ranges: if hot[oi] {
                Vec::new()
            } else {
                std::mem::take(ranges)
            },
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
    let symbol_shapes = if inputs
        .symtab_policy
        .first()
        .is_some_and(|flags| flags & 1 != 0)
    {
        inputs
            .objects
            .par_iter()
            .map(bald_pe_incr_symbol_policy::symbol_shape)
            .collect()
    } else {
        Vec::new()
    };
    State {
        symbol_shapes,
        symtab_policy,
        machine: inputs.machine,
        image_base: inputs.image_base,
        // A patch checks the output is this image: the state may outlive it.
        image_hash: bald_pe_incr_image::image::digest(inputs.image),
        code: inputs.code.clone(),
        outputs,
        guard_sources: None,
        names,
        added: Vec::new(),
        used,
        referencers,
        referencer_objects,
        in_patch: Default::default(),
        kept_aliases: kept_aliases(inputs),
        local_imports: local_imports(inputs),
        weak_defaults,
        missing_entry: (!inputs.entry.is_empty()
            && !inputs.definitions.contains_key(inputs.entry.as_bytes()))
        .then(|| name_key(inputs.entry.as_bytes())),
        chain_names: chain_names(inputs),
        exporters: exporters(inputs, &refs),
        // As `codeview_guid_and_digests` mixes them.
        guid_imports: inputs.guid_imports.map(|imports| {
            (imports.iter())
                .flat_map(|i| {
                    [
                        i.machine.to_le_bytes().to_vec(),
                        i.dll.as_bytes().to_vec(),
                        i.name.as_bytes().to_vec(),
                        i.import_name.as_bytes().to_vec(),
                        i.import_type.to_le_bytes().to_vec(),
                        i.name_type.to_le_bytes().to_vec(),
                        i.ordinal_or_hint.to_le_bytes().to_vec(),
                    ]
                })
                .collect()
        }),
        owners: Default::default(),
        placed_owners: Vec::new(),
        referenced: Vec::new(),
        archives: inputs.archives.to_vec(),
        indexes: inputs.indexes.to_vec(),
        updated_indexes: Vec::new(),
        importable: inputs.importable.clone(),
        objects,
        pdata,
        merges: merges(inputs),
        groups: groups(inputs),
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
                .filter(|s| bald_pe_incr_state::state::refers(object, s))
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
        .chain(
            p.export_requests
                .iter()
                .flat_map(|e| [e.name.as_bytes(), e.target.as_bytes()]),
        )
        .chain(
            p.directive_aliases
                .iter()
                .chain(&p.weak_aliases)
                .flat_map(|&(a, b)| [a, b]),
        )
        .chain(
            p.alternate_by_source
                .iter()
                .chain(&p.coff_weak_by_source)
                .flat_map(|(&a, &b)| [a, b]),
        )
        .chain([inputs.entry.as_bytes()]);
    keys.extend(roots.map(|name| (fx(name), u32::MAX)));
    // A local import's pointer (`__imp_X` the link made, not an import's
    // slot) holds X's address, which a patch does not rewrite: X stays put.
    keys.par_extend((inputs.definitions.par_iter()).filter_map(|(name, def)| {
        let target = name.strip_prefix(b"__imp_")?;
        (def.source().is_none()
            && !(inputs.import_slots).contains_key(&*String::from_utf8_lossy(target)))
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
                object
                    .weak_fallback_index(bald_coff_types::SymbolId::from_usize_unchecked(index))?;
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
                && !(inputs.import_slots).contains_key(&*String::from_utf8_lossy(&name[6..]))
        })
        .map(|(name, _)| name)
        .collect();
    if names.is_empty() {
        return Vec::new();
    }
    // `u32::MAX - 1`: /IGNORE:4217, which warns of none.
    let marks: &[u32] = if inputs.ignore_local_imports {
        &[u32::MAX, u32::MAX - 1]
    } else {
        &[u32::MAX]
    };
    let mut out: Vec<(u128, u32)> = (names.iter())
        .flat_map(|n| marks.iter().map(|&m| (name_key(n), m)))
        .collect();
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
    let mut names: FxHashSet<&[u8]> = (aliases.iter())
        .map(|&(_, to)| to)
        .filter(|to| sources.contains(to))
        .collect();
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
fn chain_bits<'o>(
    object: &'o CoffObject<'_>,
    names: &FxHashSet<&[u8]>,
) -> impl Iterator<Item = (&'o [u8], u8)> {
    let mut bits: FxHashMap<&'o [u8], u8> = FxHashMap::default();
    for symbol in &object.symbols {
        let name = object.symbol_name(symbol);
        if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL && names.contains(name)
        {
            *bits.entry(name).or_default() |= if symbol.section_number > 0 { 2 } else { 1 };
        }
    }
    bits.into_iter()
}

/// Each archive member with export directives, the names it defines, and
/// the other objects that refer to them (`State::exporters`).
fn exporters(
    inputs: &Inputs<'_, '_>,
    refs: &[(u64, u32)],
) -> Vec<bald_pe_incr_state::state::Exporter> {
    (inputs.objects.iter().enumerate())
        .filter(|(_, object)| {
            object.name.ends_with(')') && object.directive_values(b"export").next().is_some()
        })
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
    let mut merges: Vec<(Vec<u8>, u32)> =
        merges.into_iter().map(|(n, o)| (n.to_vec(), o)).collect();
    merges.sort_unstable();
    merges
}

/// The groups of data sections placed under two or more names
/// (`State::groups`).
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
                if placement.dropped
                    || object.sections[si].characteristics & IMAGE_SCN_CNT_CODE != 0
                {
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
    let mut groups: Vec<Vec<u8>> = seen
        .into_iter()
        .filter(|(_, (_, joined))| *joined)
        .map(|(group, _)| group.to_vec())
        .collect();
    groups.sort_unstable();
    groups
}

/// Each object's contributions as runs no other object's interrupts:
/// (output section, offset, length).
fn runs(inputs: &Inputs<'_, '_>, hot: &[bool]) -> Vec<Vec<(u32, u64, u64)>> {
    let p = inputs.prepared;
    // Every contribution as (output, offset, end, object, never moves),
    // sorted by place.
    let mut all: Vec<(u32, u64, u64, u32, bool)> = inputs
        .objects
        .par_iter()
        .zip(&p.placements)
        .enumerate()
        .flat_map_iter(|(oi, (object, placements))| {
            placements
                .iter()
                .enumerate()
                .filter_map(move |(si, placement)| {
                    if placement.dropped
                        || placement.folded
                        || exception_records(object.section_name_at(si))
                    {
                        return None;
                    }
                    let header = &object.sections[si];
                    let size = if hot[oi] {
                        bald_pe_write_plan::incremental_slot(object, si)
                    } else if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                        u64::from(header.size_of_raw_data.max(header.virtual_size))
                    } else {
                        u64::from(header.size_of_raw_data)
                    };
                    (size != 0).then(|| {
                        (
                            placement.out.index() as u32,
                            placement.off,
                            placement.off + size,
                            oi as u32,
                            fixed_position(object.section_name_at(si)),
                        )
                    })
                })
        })
        .collect();
    all.par_sort_unstable_by_key(|c| (c.0, c.1));
    let mut runs = vec![Vec::new(); inputs.objects.len()];
    let mut i = 0;
    while i < all.len() {
        let (out, start, mut end, oi, fixed) = all[i];
        let mut j = i + 1;
        // Alignment padding between one object's contributions is its own.
        // Sections that may never move get runs of their own.
        while j < all.len()
            && all[j].0 == out
            && all[j].3 == oi
            && all[j].4 == fixed
            && all[j].1 <= end + 64
        {
            end = end.max(all[j].2);
            j += 1;
        }
        let out = out | if fixed { FIXED_RUN } else { 0 };
        runs[oi as usize].push((out, start, end - start));
        i = j;
    }
    runs
}

/// `.pdata` sections: a patch sorts the image's exception table again, so
/// their records have no place an object keeps, and freeing one by its old
/// offset would wipe other objects' records.
fn exception_records(name: &[u8]) -> bool {
    name == b".pdata" || name.starts_with(b".pdata$")
}

fn detail(inputs: &Inputs<'_, '_>, oi: usize, object: &CoffObject<'_>) -> ObjectDetail {
    let p = inputs.prepared;
    let keys = section_keys(object, &p.comdats[oi]);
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
        if !inputs
            .definitions
            .get(name)
            .is_some_and(|d| d.is_source(oi, i))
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
            let slot_end =
                out.rva + placement.off + bald_pe_write_plan::incremental_slot(object, si);
            let next = externals
                .get(at + 1)
                .filter(|next| next.0 == si)
                .map_or(slot_end, |next| next.1);
            Pinned {
                key: name_key(object.symbol_name(&object.symbols[i])),
                rva,
                thunk_room: if code {
                    next.min(slot_end).saturating_sub(rva)
                } else {
                    0
                },
            }
        })
        .collect();
    ObjectDetail {
        sections,
        pinned,
        pdb_state: inputs
            .pdb_states
            .get(oi)
            .map(|state| pdb_state(state))
            .unwrap_or_default(),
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
