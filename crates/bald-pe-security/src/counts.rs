//! Count ordinary CFG targets without collecting every symbol in the link.
use super::{Table, Target};
use bald_coff::CoffObject;
use bald_coff_types::{
    IMAGE_SCN_MEM_EXECUTE, IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_SECTION, IMAGE_SYM_CLASS_WEAK_EXTERNAL, SymbolId,
};
use bald_pe_image_layout::symbols::ImportAddresses;
use bald_pe_write_prepare::Prepared;
use rayon::iter::{
    IndexedParallelIterator as _, IntoParallelIterator as _, IntoParallelRefIterator as _, ParallelIterator as _,
};
use rayon::slice::ParallelSliceMut as _;
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Clone, Copy)]
struct Native {
    rva: u64,
    executable: bool,
    function: bool,
}

fn native(objects: &[CoffObject<'_>], prepared: &Prepared<'_>, oi: usize, id: SymbolId) -> Option<Native> {
    let object = objects.get(oi)?;
    let symbol = object.symbols.get(id.index())?;
    let section = usize::try_from(symbol.section_number.checked_sub(1)?).ok()?;
    let placement = prepared.placements.get(oi)?.get(section)?;
    if placement.dropped
        || placement.local_only
            && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && prepared.comdats[oi][section].is_some_and(|role| role.replaces_name(object.symbol_name(symbol)))
    {
        return None;
    }
    let out = &prepared.outsecs[placement.out.index()];
    if out.size == 0 {
        return None;
    }
    let value = if symbol.storage_class == IMAGE_SYM_CLASS_SECTION { 0 } else { u64::from(symbol.value) };
    Some(Native {
        rva: out.rva + placement.off + value,
        executable: out.chars & IMAGE_SCN_MEM_EXECUTE != 0,
        function: symbol.sym_type & 0x30 == 0x20,
    })
}

/// The lists the resolver defines (each also with i386's extra underscore).
const SYNTHETIC: [&[u8]; 4] =
    [b"__RUNTIME_PSEUDO_RELOC_LIST__", b"__RUNTIME_PSEUDO_RELOC_LIST_END__", b"__CTOR_LIST__", b"__DTOR_LIST__"];

/// One object's live definitions of wanted names.
type Definitions<'a> = Vec<(&'a [u8], Native)>;

/// Aliases, absolute or common definitions and ambiguous names retain the
/// full resolver. An input whose own symbol has no address (an undefined or
/// weak reference, or a copy in a dropped COMDAT) is looked up by name, as
/// the full resolver does: its one live native definition, else an import.
pub(super) fn direct<'a, 'p: 'a>(
    objects: &'a [CoffObject<'_>],
    prepared: &Prepared<'p>,
    tables: &'a [Table; 5],
    imports: &ImportAddresses,
) -> Option<Vec<usize>> {
    // The names to look up, from every entry in parallel (Chromium: 1M).
    let names: Vec<Option<Option<&'a [u8]>>> = (tables.par_iter().flat_map(|table| &table.entries))
        .map(|entry| match entry {
            Target::Named(name) => Some(Some(name.as_slice())),
            Target::Input(oi, id, _) if native(objects, prepared, *oi, *id).is_none() => {
                let object = objects.get(*oi)?;
                let symbol = object.symbols.get(id.index())?;
                // The resolver gives these no local address, so it looks them
                // up by name: no section (an undefined or weak external), or a
                // dropped or displaced COMDAT copy. A symbol of an empty
                // output section keeps the full resolver.
                if symbol.section_number <= 0
                    && symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                    && symbol.storage_class != IMAGE_SYM_CLASS_WEAK_EXTERNAL
                {
                    return None;
                }
                if let Ok(section) = usize::try_from(symbol.section_number - 1) {
                    let placement = prepared.placements[*oi][section];
                    let displaced = placement.local_only
                        && prepared.comdats[*oi][section]
                            .is_some_and(|role| role.replaces_name(object.symbol_name(symbol)));
                    if !placement.dropped && !displaced {
                        return None;
                    }
                }
                Some(Some(object.symbol_name(symbol)))
            }
            Target::Input(..) | Target::Delay(..) => Some(None),
        })
        .collect();
    if names.iter().any(Option::is_none) {
        return None;
    }
    let mut wanted: FxHashSet<&'a [u8]> = names.into_par_iter().flatten().flatten().collect();
    // A weak or alternate name resolves through its fallback: want those too.
    let mut changed = true;
    while changed {
        changed = false;
        for (&name, &fallback) in prepared.coff_weak_by_source.iter().chain(&prepared.alternate_by_source) {
            if wanted.contains(name) && wanted.insert(fallback) {
                changed = true;
            }
        }
    }
    let lengths = wanted.iter().fold((usize::MAX, 0), |(min, max), name| (min.min(name.len()), max.max(name.len())));
    // Each object's live definitions of the wanted names, in parallel
    // (Chromium: 1M CFG entries naming other objects' functions).
    let found: Vec<Option<Definitions<'a>>> = if wanted.is_empty() {
        Vec::new()
    } else {
        (objects.par_iter().enumerate())
            .map(|(oi, object)| {
                let mut found = Vec::new();
                for (si, symbol) in object.symbols.iter().enumerate() {
                    // Most are references (undefined, value 0): no definition.
                    if symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL
                        || symbol.section_number == 0 && symbol.value == 0
                        || (symbol.name_len as usize) < lengths.0
                        || (symbol.name_len as usize) > lengths.1
                    {
                        continue;
                    }
                    let name = object.symbol_name(symbol);
                    if !wanted.contains(name) {
                        continue;
                    }
                    // Absolute and common definitions: the full resolver decides.
                    if symbol.section_number < 0 || symbol.section_number == 0 && symbol.value != 0 {
                        return None;
                    }
                    if let Some(target) = native(objects, prepared, oi, SymbolId::from_u32(si as u32)) {
                        found.push((name, target));
                    }
                }
                Some(found)
            })
            .collect()
    };
    let mut named = FxHashMap::default();
    for found in found {
        for (name, target) in found? {
            if named.insert(name, target).is_some() {
                return None;
            }
        }
    }
    let local_weak: FxHashSet<&[u8]> = prepared.local_weak.iter().map(|alias| alias.name).collect();
    // Names the resolver may define without a native definition: aliases,
    // commons, its lists and section symbols. Any other name with no
    // native definition, import or fallback is undefined: no CFG target.
    let aliases: FxHashSet<&[u8]> =
        prepared.weak_aliases.iter().chain(&prepared.directive_aliases).map(|&(name, _)| name).collect();
    let undefined = |name: &[u8]| {
        !SYNTHETIC.contains(&name)
            && !name.strip_prefix(b"_").is_some_and(|name| SYNTHETIC.contains(&name))
            && !name.starts_with(b".")
            && !prepared.common_place.contains_key(name)
            && !aliases.contains(name)
            && !local_weak.contains(name)
    };
    // The full resolver's `named`: a definition; else a weak name's
    // fallback, an import, then an /ALTERNATENAME target. A name that
    // resolves to none of them keeps the full resolver.
    let steps = prepared.coff_weak_by_source.len() + prepared.alternate_by_source.len();
    let by_name = |mut name: &'a [u8], kind: usize, typed: bool| -> Option<Option<u64>> {
        for _ in 0..=steps {
            if let Some(target) = named.get(name) {
                return Some((kind != 0 || target.executable && (!typed || target.function)).then_some(target.rva));
            }
            if local_weak.contains(name) {
                return None;
            }
            if let Some(&fallback) = prepared.coff_weak_by_source.get(name) {
                name = fallback;
                continue;
            }
            let imported = if kind == 1 {
                name.strip_prefix(b"__imp_").and_then(|name| imports.slots.get(name))
            } else {
                imports.thunks.get(name)
            };
            if let Some(&rva) = imported {
                return Some(Some(rva));
            }
            match prepared.alternate_by_source.get(name) {
                Some(&next) => name = next,
                None => return undefined(name).then_some(None),
            }
        }
        None
    };
    // Each table's targets, in parallel; any entry the full resolver must
    // decide makes the whole count its.
    let mut counts = Vec::with_capacity(tables.len());
    for (kind, table) in tables.iter().enumerate() {
        let targets: Vec<Option<Option<u64>>> = (table.entries.par_iter())
            .map(|entry| match entry {
                Target::Input(oi, id, explicit) => match native(objects, prepared, *oi, *id) {
                    Some(target) => {
                        Some((*explicit || kind != 0 || target.executable && target.function).then_some(target.rva))
                    }
                    None => {
                        let object = &objects[*oi];
                        by_name(object.symbol_name(&object.symbols[id.index()]), kind, kind == 0 && !*explicit)
                    }
                },
                Target::Named(name) => by_name(name, kind, kind == 0),
                Target::Delay(_, offset) => Some(
                    prepared
                        .delay_layout
                        .map(|layout| prepared.outsecs[layout.text.index()].rva + layout.text_off + offset),
                ),
            })
            .collect();
        let mut values = Vec::with_capacity(targets.len());
        for target in targets {
            values.extend(target?);
        }
        values.par_sort_unstable();
        values.dedup();
        counts.push(values.len());
    }
    Some(counts)
}
