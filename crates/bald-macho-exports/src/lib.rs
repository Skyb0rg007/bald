//! The symbols a Mach-O image exports through its dyld export trie.

use bald_macho_core::{Def, MachoPlacements, OutSec, OutputMode};
use bald_macho_dyld::Export;
use bald_macho_ids::{AtomId, InputSymbolId};
use bald_macho_input::MachoObject;
use bald_macho_link_synthetics::common::Symbol as CommonSymbol;
use bald_macho_names::{NameId, NameTable, ObjectNames};
use bald_macho_types::{S_THREAD_LOCAL_VARIABLES, SECTION_TYPE};
use bald_symbol_pattern::bytes::{BytePattern, PatternSet};
use rustc_hash::{FxHashMap, FxHashSet};

pub struct ExportInputs<'a, 'image> {
    pub objects: &'a [MachoObject<'a>],
    pub placements: &'a MachoPlacements,
    pub sections: &'image [OutSec],
    pub globals: &'a FxHashMap<NameId, Def>,
    /// Weak names resolution found hidden.
    pub hidden_weak: &'a FxHashSet<NameId>,
    pub object_names: &'a ObjectNames,
    pub common_symbols: &'a [CommonSymbol],
    pub names: &'a NameTable<'a>,
    pub aliases: &'a [(String, String)],
    pub exported: Option<&'a [BytePattern]>,
    pub unexported: Option<&'a [BytePattern]>,
    /// Names linked dylibs export as weak definitions.
    pub dylib_weak_exports: &'a FxHashSet<&'a [u8]>,
    pub mode: OutputMode,
    /// The image's base address; see `HeaderOptions::base`.
    pub base: u64,
}

pub struct Exports<'a> {
    /// Exported strong definitions replacing weak definitions in linked dylibs.
    pub strong_overrides: Vec<&'a [u8]>,
    pub exports: Vec<Export<'a>>,
    /// MH_WEAK_DEFINES: the image exports a weak definition, or overrides
    /// one a linked dylib exports, so dyld must coalesce against it.
    pub weak_defines: bool,
}

/// The image's exports. Executables export too: dyld resolves `dlsym`,
/// plugins' flat lookups and weak coalescing against the main image
/// through its trie.
pub fn collect<'a>(input: &ExportInputs<'a, '_>) -> Exports<'a> {
    if !input.mode.has_dyld() {
        return Exports {
            exports: Vec::new(),
            strong_overrides: Vec::new(),
            weak_defines: false,
        };
    }
    let mut exports = collect_exports(input);
    if !input.mode.is_dylib_like() {
        exports.push(Export {
            name: b"__mh_execute_header",
            addr: 0,
            weak: false,
            thread_local: false,
            absolute: false,
            reexport: None,
        });
    }
    filter_exports(&mut exports, input.exported, input.unexported);
    // Names a dylib exports weak are few; only those defined here can be
    // overridden, so the exports are scanned only if one is.
    let overridden: FxHashSet<&[u8]> = (input.dylib_weak_exports.iter().copied())
        .filter(|name| {
            (input.names.find(name)).is_some_and(|name| input.globals.contains_key(&name))
        })
        .collect();
    let strong_overrides: Vec<_> = if overridden.is_empty() {
        Vec::new()
    } else {
        exports
            .iter()
            .filter(|export| !export.weak && overridden.contains(export.name))
            .map(|export| export.name)
            .collect()
    };
    let weak_defines = exports.iter().any(|export| export.weak) || !strong_overrides.is_empty();
    Exports {
        strong_overrides,
        exports,
        weak_defines,
    }
}

fn collect_exports<'a>(input: &ExportInputs<'a, '_>) -> Vec<Export<'a>> {
    let &ExportInputs {
        objects,
        placements,
        sections,
        globals,
        hidden_weak,
        object_names,
        common_symbols,
        names,
        aliases,
        base,
        ..
    } = input;
    use rayon::prelude::*;
    // Per object in parallel, concatenated in object order.
    let mut exports: Vec<Export<'a>> = objects
        .par_iter()
        .enumerate()
        .flat_map_iter(|(object_index, object)| {
            (object.symbols.iter().enumerate()).filter_map(move |(symbol_index, symbol)| {
                if symbol.is_stab()
                    || !symbol.is_ext()
                    || (symbol.is_private_ext() && !symbol.is_weak_def())
                {
                    return None;
                }
                // LLD exports absolutes less the image base. Apple's ld64
                // uses the raw value; this frontend follows LLD.
                if symbol.is_absolute() {
                    return Some(Export {
                        name: object.sym_name(symbol),
                        addr: symbol.n_value.wrapping_sub(base),
                        weak: false,
                        thread_local: false,
                        absolute: true,
                        reexport: None,
                    });
                }
                if !symbol.is_defined_sect() {
                    return None;
                }
                let section = object.sym_sect[symbol_index];
                // Only the copy resolution chose exports a weak definition,
                // and only if the merged visibility is not hidden.
                if symbol.is_weak_def() {
                    let name = object_names.get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                    let chosen = matches!(
                        globals.get(&name),
                        Some(&Def::Section { obj, sect, value })
                            if obj.index() == object_index
                                && sect == section
                                && value == symbol.n_value
                    );
                    if !chosen || hidden_weak.contains(&name) {
                        return None;
                    }
                }
                let section_index = section.index();
                let placement =
                    placements.get(AtomId::from_indices_unchecked(object_index, section_index))?;
                let input_section = &object.sections[section_index];
                // A malformed value outside its section gets no export.
                let address = sections[placement.out_sec.index()]
                    .addr
                    .checked_add(placement.offset)?
                    .checked_add(symbol.n_value.checked_sub(input_section.addr)?)?;
                Some(Export {
                    name: object.sym_name(symbol),
                    addr: address.checked_sub(base)?,
                    weak: symbol.is_weak_def(),
                    thread_local: sections[placement.out_sec.index()].flags & SECTION_TYPE
                        == S_THREAD_LOCAL_VARIABLES,
                    absolute: false,
                    reexport: None,
                })
            })
        })
        .collect();
    exports.extend(common_symbols.iter().filter(|symbol| !symbol.private).map(
        |CommonSymbol { name, address, .. }| Export {
            name: &names[*name],
            addr: address - base,
            weak: false,
            thread_local: false,
            absolute: false,
            reexport: None,
        },
    ));
    // Aliases inherit the chosen target's kind, weakness and visibility,
    // before export lists filter either name. Resolve chains in either order.
    if !aliases.is_empty() {
        let hidden =
            bald_macho_link_synthetics::common::hidden_aliases(common_symbols, names, aliases);
        let capacity = if aliases.len() == 1 {
            2
        } else {
            exports.len() + aliases.len()
        };
        let mut by_name: FxHashMap<&[u8], usize> =
            FxHashMap::with_capacity_and_hasher(capacity, Default::default());
        for (index, export) in exports.iter().enumerate() {
            if let [(real, alias)] = aliases
                && export.name != real.as_bytes()
                && export.name != alias.as_bytes()
            {
                continue;
            }
            by_name.insert(export.name, index);
        }
        exports.reserve(aliases.len());
        loop {
            let before = exports.len();
            for (real, alias) in aliases {
                if hidden.contains(alias.as_bytes()) || by_name.contains_key(alias.as_bytes()) {
                    continue;
                }
                let export = if let Some(&index) = by_name.get(real.as_bytes()) {
                    Export {
                        name: alias.as_bytes(),
                        ..exports[index]
                    }
                } else if let Some(&Def::Common { addr }) = names
                    .find(real.as_bytes())
                    .and_then(|name| globals.get(&name))
                {
                    // Synthetic header/DSO-handle definitions have no input export.
                    let Some(addr) = addr.checked_sub(base) else {
                        continue;
                    };
                    Export {
                        name: alias.as_bytes(),
                        addr,
                        weak: false,
                        thread_local: false,
                        absolute: false,
                        reexport: None,
                    }
                } else {
                    continue;
                };
                by_name.insert(alias.as_bytes(), exports.len());
                exports.push(export);
            }
            if exports.len() == before {
                break;
            }
        }
    }
    exports
}

fn filter_exports(
    exports: &mut Vec<Export<'_>>,
    exported: Option<&[BytePattern]>,
    unexported: Option<&[BytePattern]>,
) {
    if let Some(patterns) = exported {
        let patterns = PatternSet::new(patterns);
        exports.retain(|export| patterns.matches(export.name));
    }
    if let Some(patterns) = unexported {
        let patterns = PatternSet::new(patterns);
        exports.retain(|export| !patterns.matches(export.name));
    }
}

pub struct WeakDefinitionInputs<'a> {
    pub objects: &'a [MachoObject<'a>],
    pub globals: &'a FxHashMap<NameId, Def>,
    pub hidden_weak: &'a FxHashSet<NameId>,
    pub object_names: &'a ObjectNames,
    pub names: &'a NameTable<'a>,
    pub aliases: &'a [(String, String)],
    pub exported: Option<&'a [BytePattern]>,
    pub unexported: Option<&'a [BytePattern]>,
    /// Names linked dylibs export as weak definitions.
    pub dylib_weak_exports: &'a FxHashSet<&'a [u8]>,
    pub mode: OutputMode,
}

/// The exported weak definitions dyld may coalesce with another image's copy,
/// so that references to them must be weak-bound. A dylib is loaded into
/// programs that may define the same names, so all of its exported weak
/// definitions count; an executable only competes with the weak exports of
/// the dylibs it links.
pub fn weak_definitions(input: &WeakDefinitionInputs<'_>) -> FxHashSet<NameId> {
    if !input.mode.has_dyld()
        || !input
            .objects
            .iter()
            .any(|object| object.has_weak_definitions)
    {
        return FxHashSet::default();
    }
    use rayon::prelude::*;
    let mut weak: FxHashSet<NameId> = input
        .objects
        .par_iter()
        .enumerate()
        .filter(|(_, object)| object.has_weak_definitions)
        .flat_map_iter(|(object_index, object)| {
            (object.symbols.iter().enumerate()).filter_map(move |(symbol_index, symbol)| {
                if symbol.is_stab()
                    || !symbol.is_ext()
                    || !symbol.is_defined_sect()
                    || !symbol.is_weak_def()
                {
                    return None;
                }
                let name = input
                    .object_names
                    .get(InputSymbolId::from_indices_unchecked(
                        object_index,
                        symbol_index,
                    ));
                // Only the copy resolution chose is the definition.
                let chosen = matches!(
                    input.globals.get(&name),
                    Some(&Def::Section { obj, sect, value })
                        if obj.index() == object_index
                            && sect == object.sym_sect[symbol_index]
                            && value == symbol.n_value
                );
                (chosen && !input.hidden_weak.contains(&name)).then_some(name)
            })
        })
        .collect();
    if !weak.is_empty() {
        loop {
            let before = weak.len();
            for (real, alias) in input.aliases {
                if let Some(real) = input.names.find(real.as_bytes())
                    && weak.contains(&real)
                    && let Some(alias) = input.names.find(alias.as_bytes())
                {
                    weak.insert(alias);
                }
            }
            if weak.len() == before {
                break;
            }
        }
    }
    let exported = input.exported.map(PatternSet::new);
    let unexported = input.unexported.map(PatternSet::new);
    let export_kept = |name: &NameId| {
        let bytes = &input.names[*name];
        exported
            .as_ref()
            .is_none_or(|patterns| patterns.matches(bytes))
            && unexported
                .as_ref()
                .is_none_or(|patterns| !patterns.matches(bytes))
    };
    weak.retain(export_kept);
    weak
}

/// A `-flat_namespace` dylib's exported strong definitions: dyld looks each
/// reference up by name in every image, so the dylib's own calls, GOT loads
/// and pointers to them are bound by flat lookup, as ld64.lld makes them
/// interposable. Weak definitions are `weak_definitions`' already.
pub fn interposable_definitions(input: &WeakDefinitionInputs<'_>) -> FxHashSet<NameId> {
    if !input.mode.has_dyld() || !input.mode.is_dylib_like() {
        return FxHashSet::default();
    }
    let mut names = FxHashSet::default();
    for (object_index, object) in input.objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab()
                || !symbol.is_ext()
                || symbol.is_private_ext()
                || !symbol.is_defined_sect()
                || symbol.is_weak_def()
            {
                continue;
            }
            let name = (input.object_names).get(InputSymbolId::from_indices_unchecked(
                object_index,
                symbol_index,
            ));
            names.insert(name);
        }
    }
    if !input.aliases.is_empty() {
        loop {
            let before = names.len();
            for (real, alias) in input.aliases {
                if let Some(real) = input.names.find(real.as_bytes())
                    && names.contains(&real)
                    && let Some(alias) = input.names.find(alias.as_bytes())
                {
                    names.insert(alias);
                }
            }
            if names.len() == before {
                break;
            }
        }
    }
    if input.exported.is_some() || input.unexported.is_some() {
        let policy = bald_macho_link_synthetics::common::IndexedVisibility::new(
            input.exported,
            input.unexported,
            None,
        );
        names.retain(|&name| policy.is_exported(&input.names[name]));
    }
    names
}
