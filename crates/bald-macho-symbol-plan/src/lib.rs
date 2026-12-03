use anyhow::Result;
use bald_macho_core::Def;
use bald_macho_ids::{DylibOrdinal, InputSymbolId, ObjectId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Definition as CommonDefinition;
use bald_macho_names::{NameId, NameTable, ObjectNames, diagnostic_symbol};
use bald_macho_types::N_WEAK_REF;
use bald_symbol_pattern::bytes::{BytePattern, PatternSet};
use rustc_hash::{FxHashMap, FxHashSet};
use std::collections::hash_map::Entry;

pub struct Plan {
    pub alias_warnings: Vec<String>,
    pub globals: FxHashMap<NameId, Def>,
    pub commons: FxHashMap<NameId, CommonDefinition>,
    pub import_aliases: FxHashMap<NameId, NameId>,
    pub alias_common_targets: FxHashMap<NameId, NameId>,
    pub weak_imports: FxHashSet<NameId>,
    /// Original undefined references, collected only for dead-strip dylib policy.
    pub resolved_imports: Vec<NameId>,
    /// Weak names whose merged visibility is hidden: every copy is private
    /// extern or auto-hidden. They stay out of the exports.
    pub hidden_weak: FxHashSet<NameId>,
}

pub struct ResolveInputs<'a, 'n> {
    pub aliases: &'a [(String, String)],
    pub exported: Option<&'a [BytePattern]>,
    pub objects: &'a [MachoObject<'a>],
    pub base: u64,
    /// `__mh_execute_header`, `__mh_dylib_header` or `__mh_bundle_header`.
    pub header_symbol: &'static [u8],
    pub dylib_uses: &'a [bald_macho_core::DylibUse],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub names: &'a mut NameTable<'n>,
    pub object_names: &'a ObjectNames,
    pub demangle: bool,
    /// Dead-strip liveness, which drops commons nothing live names.
    pub live: Option<&'a bald_macho_live_state::LiveSections>,
    pub track_resolved_imports: bool,
    /// See `MachoOpts::max_default_common_align`.
    pub max_default_common_align: u8,
}

pub fn resolve(input: ResolveInputs<'_, '_>) -> Result<Plan> {
    let ResolveInputs {
        aliases,
        exported,
        objects,
        base,
        header_symbol,
        dylib_uses,
        import_ordinal,
        names,
        object_names,
        demangle,
        live,
        track_resolved_imports,
        max_default_common_align,
    } = input;
    // Weak imports read only the objects' references, so they are found
    // while definitions resolve.
    let (globals, ImportFacts { weak_imports, mut resolved_imports }) = rayon::join(
        || defined_symbols(objects, object_names, demangle),
        || import_facts(objects, dylib_uses, import_ordinal, object_names, track_resolved_imports.then_some(names)),
    );
    let Definitions { mut globals, weak_defs: mut weak, absolute } = globals?;
    // Canonical aliases were chosen before liveness. A selected strong alias
    // replaces an original weak definition just as an ordinary strong one does.
    for (_, alias) in aliases {
        if let Some(name) = names.find(alias.as_bytes())
            && weak.remove(&name).is_some()
        {
            globals.remove(&name);
        }
    }
    for spelling in [b"___dso_handle".as_slice(), header_symbol] {
        let name = names.intern_unchecked(spelling);
        if globals.contains_key(&name) && !weak.contains_key(&name) {
            return Err(bald_error::resolution(format!(
                "duplicate symbol: {} (defined in an input object and <internal>)",
                diagnostic_symbol(spelling, demangle)
            )));
        }
        globals.insert(name, Def::Common { addr: base });
    }
    let explicit = exported.filter(|_| !weak.is_empty()).map(PatternSet::new);
    let hidden_weak: FxHashSet<NameId> = (weak.into_iter())
        .filter_map(|(name, hidden)| {
            (hidden & 1 != 0
                && (hidden & 2 != 0 || explicit.as_ref().is_none_or(|patterns| !patterns.matches(&names[name]))))
            .then_some(name)
        })
        .collect();
    let mut commons = common_symbols(objects, &globals, object_names, max_default_common_align);
    // Resolution happens before GC. A common that later dies still
    // satisfied its original references without using a dylib export.
    resolved_imports =
        keep_imports(resolved_imports, |name| !globals.contains_key(name) && !commons.contains_key(name));
    if let Some(live) = live {
        commons.retain(|name, _| live.name_is_referenced(name.index()));
        // Only an absolute definition is dropped, so only names that had
        // one are visited rather than every definition.
        for name in absolute {
            if matches!(globals.get(&name), Some(Def::Absolute { .. })) && !live.name_is_referenced(name.index()) {
                globals.remove(&name);
            }
        }
    }
    let aliases = bald_macho_aliases::resolve::resolve_with_warnings(
        aliases,
        &commons,
        &mut globals,
        names,
        import_ordinal,
        demangle,
        |name| live.is_none_or(|live| live.name_is_referenced(name.index())),
    )?;
    let alias_warnings = aliases.warnings;
    let alias_common_targets = aliases.commons;
    let import_aliases = aliases.imports;
    Ok(Plan {
        alias_warnings,
        globals,
        commons,
        alias_common_targets,
        import_aliases,
        weak_imports,
        resolved_imports,
        hidden_weak,
    })
}

struct Definitions {
    globals: FxHashMap<NameId, Def>,
    /// Each still-weak name, and whether every copy so far is hidden.
    weak_defs: FxHashMap<NameId, u8>,
    /// Every name an absolute definition was recorded for.
    absolute: Vec<NameId>,
}

fn defined_symbols(objects: &[MachoObject], object_names: &ObjectNames, demangle: bool) -> Result<Definitions> {
    use rayon::prelude::*;
    // Each object's external definitions, found in parallel; the merge
    // below stays in object order, so which definition wins is unchanged.
    // (name, definition, if weak whether hidden, symbol index)
    type Definition = (NameId, Def, Option<u8>, usize);
    let per_object: Vec<Vec<Definition>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            let special = object.sections.iter().any(|section| {
                section.in_segment(bald_macho_types::Segment::Llvm)
                    || matches!(section.sect_type(), 0x2..=0x5 | 0xe)
                    || matches!(section.sectname.as_str(), "__cfstring" | "__objc_classrefs")
            });
            (object.symbols.iter().enumerate())
                .filter(|(index, symbol)| {
                    !symbol.is_stab()
                        && !object.is_lto_weak_loser(*index)
                        && symbol.is_ext()
                        && (symbol.is_defined_sect() || symbol.is_absolute())
                        && (!special || !symbol.is_defined_sect() || !ignored_label(object, *index))
                })
                .map(|(symbol_index, symbol)| {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                    let definition = if symbol.is_absolute() {
                        Def::Absolute { value: symbol.n_value }
                    } else {
                        Def::Section {
                            obj: ObjectId::from_usize_unchecked(object_index),
                            sect: object.sym_sect[symbol_index],
                            value: symbol.n_value,
                        }
                    };
                    // A weak copy is hidden if private extern or auto-hidden.
                    let weak = symbol.is_weak_def().then(|| {
                        let auto = symbol.n_desc & N_WEAK_REF != 0
                            || (object.sym_name(symbol).starts_with(b"l")
                                && symbol.n_desc & bald_macho_types::REFERENCED_DYNAMICALLY == 0);
                        u8::from(symbol.is_private_ext() || auto) | (u8::from(symbol.is_private_ext()) << 1)
                    });
                    (name, definition, weak, symbol_index)
                })
                .collect()
        })
        .collect();
    let definitions = per_object.iter().map(Vec::len).sum();
    let mut globals = FxHashMap::with_capacity_and_hasher(definitions, Default::default());
    let mut weak_defs: FxHashMap<NameId, u8> = FxHashMap::default();
    let mut absolute = Vec::new();
    for (object, list) in objects.iter().zip(&per_object) {
        for &(name, definition, weak, symbol_index) in list {
            let is_absolute = matches!(definition, Def::Absolute { .. });
            match globals.entry(name) {
                Entry::Occupied(_) if weak.is_some() => {
                    if let (Some(hidden), Some(merged)) = (weak, weak_defs.get_mut(&name)) {
                        *merged &= hidden;
                    }
                }
                Entry::Occupied(mut entry) if weak_defs.remove(&name).is_some() => {
                    entry.insert(definition);
                    if is_absolute {
                        absolute.push(name);
                    }
                }
                Entry::Occupied(_) => {
                    return Err(bald_error::resolution(format!(
                        "duplicate symbol: {}",
                        diagnostic_symbol(object.sym_name(&object.symbols[symbol_index]), demangle)
                    )));
                }
                Entry::Vacant(entry) => {
                    if let Some(hidden) = weak {
                        weak_defs.insert(name, hidden);
                    }
                    entry.insert(definition);
                    if is_absolute {
                        absolute.push(name);
                    }
                }
            }
        }
    }
    Ok(Definitions { globals, weak_defs, absolute })
}

// Linker-discarded metadata and ld64's temporary literal labels never define
// a link-visible name, even when the input gives the nlist N_EXT.
#[cold]
#[inline(never)]
fn ignored_label(object: &MachoObject<'_>, index: usize) -> bool {
    let section = &object.sections[object.sym_sect[index].index()];
    if section.in_segment(bald_macho_types::Segment::Llvm) {
        return true;
    }
    if !matches!(section.sect_type(), 0x2..=0x5 | 0xe)
        && !matches!(section.sectname.as_str(), "__cfstring" | "__objc_classrefs")
    {
        return false;
    }
    matches!(object.sym_name(&object.symbols[index]).first(), Some(b'l' | b'L'))
}

fn common_symbols(
    objects: &[MachoObject],
    globals: &FxHashMap<NameId, Def>,
    object_names: &ObjectNames,
    max_default_align: u8,
) -> FxHashMap<NameId, CommonDefinition> {
    use rayon::prelude::*;
    // Each name keeps its largest size and alignment, whatever the order,
    // so objects are scanned in parallel.
    // Mach-O common alignment has four bits; keep the records compact.
    let found: Vec<Vec<(NameId, u64, u8, bool)>> = objects
        .par_iter()
        .enumerate()
        .map(|(object_index, object)| {
            (object.symbols.iter().enumerate())
                .filter(|(_, symbol)| symbol.is_common())
                .filter_map(|(symbol_index, symbol)| {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index));
                    (!globals.contains_key(&name)).then(|| {
                        (
                            name,
                            symbol.n_value,
                            // As ld64: one without an alignment of its
                            // own is aligned to its size, up to a cap.
                            match symbol.comm_align() {
                                0 => (symbol.n_value.checked_next_power_of_two())
                                    .map_or(64, |size| size.trailing_zeros() as u8)
                                    .min(max_default_align),
                                align => align as u8,
                            },
                            symbol.is_private_ext(),
                        )
                    })
                })
                .collect()
        })
        .collect();
    let mut commons: FxHashMap<NameId, CommonDefinition> = FxHashMap::default();
    for (object, found) in found.into_iter().enumerate() {
        for (name, size, align, private) in found {
            let definition = CommonDefinition { size, align: u32::from(align), private, object };
            let entry = commons.entry(name).or_insert(definition);
            if definition.size >= entry.size {
                entry.private = definition.private;
                entry.object = definition.object;
            }
            entry.size = entry.size.max(definition.size);
            entry.align = entry.align.max(definition.align);
        }
    }
    commons
}

/// `names` without those `keep` rejects, in order. Each name is checked
/// on its own, so large reference histories are filtered in parallel.
pub fn keep_imports(names: Vec<NameId>, keep: impl Fn(&NameId) -> bool + Sync + Send) -> Vec<NameId> {
    use rayon::prelude::*;
    names.into_par_iter().filter(|name| keep(name)).collect()
}

pub struct ImportFacts {
    pub weak_imports: FxHashSet<NameId>,
    pub resolved_imports: Vec<NameId>,
}

pub fn import_facts(
    objects: &[MachoObject],
    dylib_uses: &[bald_macho_core::DylibUse],
    import_ordinal: &FxHashMap<NameId, DylibOrdinal>,
    object_names: &ObjectNames,
    // The link's names, when the resolved-import history is wanted.
    track_resolved: Option<&NameTable>,
) -> ImportFacts {
    // A name is weakly imported when every reference to it is weak. Most
    // links have no weak references at all, so gather those first and only
    // then strike the names some other reference needs strongly.
    use rayon::prelude::*;
    let references = |weak_reference: bool| {
        objects.par_iter().enumerate().flat_map_iter(move |(object_index, object)| {
            object
                .symbols
                .iter()
                .enumerate()
                .filter(move |(_, symbol)| {
                    !symbol.is_stab()
                        && symbol.is_ext()
                        && symbol.is_undef()
                        && (symbol.n_desc & N_WEAK_REF != 0) == weak_reference
                })
                .map(move |(symbol_index, _)| {
                    object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index))
                })
        })
    };
    let (mut weak, resolved_imports) = if let Some(names) = track_resolved {
        // One walk marks each referenced name, and each strongly referenced
        // one, in per-name bitsets. Consumers treat the history as a set,
        // so it keeps one entry per name, in name order.
        use std::sync::atomic::{AtomicU64, Ordering::Relaxed};
        let words = names.len().div_ceil(64);
        let [referenced, strong]: [Vec<AtomicU64>; 2] =
            std::array::from_fn(|_| (0..words).map(|_| AtomicU64::new(0)).collect());
        objects.par_iter().enumerate().for_each(|(object_index, object)| {
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() || !symbol.is_ext() || !symbol.is_undef() {
                    continue;
                }
                let name = object_names.get(InputSymbolId::from_indices_unchecked(object_index, symbol_index)).index();
                let (word, bit) = (name / 64, 1u64 << (name % 64));
                for (set, wanted) in [(&referenced, true), (&strong, symbol.n_desc & N_WEAK_REF == 0)] {
                    if wanted && set[word].load(Relaxed) & bit == 0 {
                        set[word].fetch_or(bit, Relaxed);
                    }
                }
            }
        });
        let ids = |bits: &dyn Fn(usize) -> u64| -> Vec<NameId> {
            (0..words)
                .flat_map(|word| {
                    let mut set = bits(word);
                    std::iter::from_fn(move || {
                        (set != 0).then(|| {
                            let bit = set.trailing_zeros() as usize;
                            set &= set - 1;
                            word * 64 + bit
                        })
                    })
                })
                .filter_map(|index| names.id_at(index))
                .collect()
        };
        let weak = ids(&|word| referenced[word].load(Relaxed) & !strong[word].load(Relaxed)).into_iter().collect();
        (weak, ids(&|word| referenced[word].load(Relaxed)))
    } else {
        // Ordinary links allocate no reference-history vector.
        let mut weak: FxHashSet<NameId> = references(true).collect();
        if !weak.is_empty() {
            for name in references(false).collect::<Vec<_>>() {
                weak.remove(&name);
            }
        }
        (weak, Vec::new())
    };
    let weak_ordinals: FxHashSet<DylibOrdinal> = dylib_uses
        .iter()
        .enumerate()
        .filter(|(_, dylib_use)| dylib_use.weak)
        .map(|(index, _)| DylibOrdinal::from_load_command_index_unchecked(index))
        .collect();
    for (name, ordinal) in import_ordinal {
        if weak_ordinals.contains(ordinal) {
            weak.insert(*name);
        }
    }
    ImportFacts { weak_imports: weak, resolved_imports }
}
