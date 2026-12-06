use anyhow::{Result, ensure};
use bald_coff::CoffObject;
use bald_pe_names::names::NameMap;
use bald_pe_section_symbols as section_symbols;
use bald_pe_symbol_events::Definition;
use bald_pe_write_plan::{Def, NO_RVA};
use bald_pe_write_prepare::Prepared;
use bstr::BString;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

pub struct Symbols<'a> {
    pub absolutes: FxHashMap<&'a [u8], u64>,
    pub unresolved: FxHashSet<&'a [u8]>,
    pub definitions: NameMap<'a, Def>,
    pub local_rvas: Vec<Vec<u64>>,
    pub public_sources: Option<Vec<Vec<usize>>>,
    /// Synthesized local IAT names that need publics but have no input section.
    pub local_import_publics: Vec<&'a [u8]>,
    /// Referenced alternate names materialized at a native fallback definition.
    pub alias_publics: Vec<&'a [u8]>,
    /// `/FORCE` diagnostics: duplicates and unresolved roots the link kept.
    pub warnings: Vec<bald_pe_warning::Warning>,
}

impl<'a> Symbols<'a> {
    pub fn replace_definition(&mut self, name: &'a [u8], definition: Def) {
        // A later synthetic override can invalidate an input winner. Keep the
        // original collector as the fallback instead of publishing stale publics.
        if self.definitions.get(name).is_some_and(|old| old.source_object().is_some()) {
            self.public_sources = None;
        }
        self.definitions.insert(name, definition);
    }
}

pub struct ImportAddresses {
    pub idata_rva: u64,
    pub slots: FxHashMap<BString, u64>,
    pub thunks: FxHashMap<BString, u64>,
}

pub fn resolve<'a>(
    objects: &'a [CoffObject<'a>],
    options: &bald_pe_write_plan::PeOptions,
    prepared: &Prepared<'a>,
) -> Result<Symbols<'a>> {
    resolve_with_synthetics(objects, options, prepared, |_| Ok(()))
}

pub fn resolve_with_synthetics<'a>(
    objects: &'a [CoffObject<'a>],
    options: &bald_pe_write_plan::PeOptions,
    prepared: &Prepared<'a>,
    before_aliases: impl FnOnce(&mut Symbols<'a>) -> Result<()>,
) -> Result<Symbols<'a>> {
    // `/FORCE:MULTIPLE` keeps the first definition, as the multiple-definition
    // policy does, but reports each duplicate.
    let warn_multiple = options.force_multiple;
    let allow_multiple_definition = options.allow_multiple_definition || warn_multiple;
    let mut warnings = Vec::new();
    // Every object owns its local symbol slots; the ordered merge below
    // still resolves precedence and reproduces duplicate diagnostics.
    let collect_aliases = (options.coff_symbols || prepared.debug_plan.as_ref().is_some_and(|p| p.has_pdb()))
        && !prepared.directive_aliases.is_empty()
        && objects.iter().any(|object| {
            object.directive_values(bald_coff_directive_option::DirectiveOption::AlternateName).next().is_some()
        });
    let pending: Vec<_> = objects
        .par_iter()
        .enumerate()
        .map(|(index, object)| {
            bald_pe_symbol_events::events(index, object, prepared, &options.command_absolute_values, collect_aliases)
        })
        .collect();
    let groups: Vec<Vec<_>> = pending
        .par_iter()
        .map(|(_, events)| {
            events
                .iter()
                .filter_map(|event| {
                    if let Definition::Input(name, definition, _) = event { Some((*name, *definition)) } else { None }
                })
                .collect()
        })
        .collect();
    let mut definitions = NameMap::from_groups(&groups, |_, _| {});
    drop(groups);
    let collect_publics =
        !allow_multiple_definition && prepared.debug_plan.as_ref().is_some_and(|debug| debug.has_pdb());
    let duplicates: Vec<_> = pending
        .par_iter()
        .enumerate()
        .map(|(object_index, (_, events))| {
            let mut publics = Vec::new();
            if allow_multiple_definition {
                return (None, publics);
            }
            let duplicate = events.iter().enumerate().find_map(|(index, event)| {
                match event {
                    Definition::Input(name, _, symbol_index) => {
                        let first = definitions.get(name).expect("every input definition was indexed");
                        if !first.is_source(object_index, *symbol_index) {
                            return Some((index, first.source_object().unwrap()));
                        }
                        if collect_publics {
                            publics.push(*symbol_index);
                        }
                    }
                    Definition::Collected(name) => {
                        if let Some(first) = definitions.get(name) {
                            return Some((index, first.source_object().unwrap()));
                        }
                    }
                    Definition::Absolute(..) | Definition::Section(_) | Definition::Alias(_) | Definition::Error(_) => {
                    }
                }
                None
            });
            (duplicate, publics)
        })
        .collect();
    let mut alias_publics = Vec::new();
    let mut local_rvas = Vec::with_capacity(objects.len());
    let mut absolutes = FxHashMap::default();
    let command = objects.first().filter(|object| bald_coff_types::SyntheticObject::Defsym.is(&object.name));
    let command_names = std::sync::OnceLock::<FxHashSet<&[u8]>>::new();
    for (object_index, (mut local, events)) in pending.into_iter().enumerate() {
        for (event_index, event) in events.into_iter().enumerate() {
            match event {
                Definition::Alias(name) => alias_publics.push(name),
                Definition::Error(error) => return Err(error),
                Definition::Section(name) => {
                    if let Some(definition) = section_symbols::resolve(name, objects, prepared) {
                        definitions.insert_if_absent(name, definition);
                    }
                }
                Definition::Absolute(name, value, symbol_index) => {
                    if let Some(source) = definitions.get(name).and_then(|def| def.source()) {
                        if options.strict_msvc_absolutes && !(object_index == 0 && command.is_some()) {
                            return Err(bald_error::resolution(format!(
                                "duplicate symbol `{}` defined in {} and {}",
                                String::from_utf8_lossy(name),
                                objects[source.0].name,
                                objects[object_index].name
                            )));
                        }
                        if source < (object_index, symbol_index) {
                            continue;
                        }
                    }
                    if let Some(&old) = absolutes.get(name) {
                        if old != value && object_index == 0 && command.is_some() {
                            absolutes.insert(name, value);
                            continue;
                        }
                        if old != value
                            && let Some(command) = command
                            && command_names
                                .get_or_init(|| {
                                    command
                                        .symbols
                                        .iter()
                                        .filter(|s| s.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE)
                                        .map(|s| command.symbol_name(s))
                                        .collect()
                                })
                                .contains(name)
                        {
                            continue;
                        }
                        ensure!(
                            allow_multiple_definition || old == value,
                            "conflicting absolute symbol {}",
                            String::from_utf8_lossy(name)
                        );
                        if warn_multiple && old != value {
                            warnings.push(
                                format!(
                                    "duplicate absolute symbol `{}`: keeping {old:#x}, ignoring {value:#x}",
                                    String::from_utf8_lossy(name)
                                )
                                .into(),
                            );
                        }
                    }
                    absolutes.entry(name).or_insert(value);
                }
                Definition::Input(name, _, symbol_index) if allow_multiple_definition => {
                    if let Some(first) = definitions.get(name)
                        && !first.is_source(object_index, symbol_index)
                    {
                        if warn_multiple {
                            warnings.push(
                                format!(
                                    "duplicate symbol `{}` defined in {} and {}",
                                    String::from_utf8_lossy(name),
                                    objects[first.source_object().unwrap()].name,
                                    objects[object_index].name
                                )
                                .into(),
                            );
                        }
                        // References, even from this object, resolve to the
                        // first definition, as in lld-link and ld.
                        local[symbol_index] = NO_RVA;
                    }
                }
                Definition::Collected(name) if allow_multiple_definition => {
                    if warn_multiple && let Some(first) = definitions.get(name) {
                        warnings.push(
                            format!(
                                "duplicate symbol `{}` defined in {} and {}",
                                String::from_utf8_lossy(name),
                                objects[first.source_object().unwrap()].name,
                                objects[object_index].name
                            )
                            .into(),
                        );
                    }
                }
                Definition::Input(name, _, _) | Definition::Collected(name) => {
                    if let Some((index, first)) = duplicates[object_index].0
                        && event_index == index
                    {
                        return Err(bald_error::resolution(format!(
                            "duplicate symbol `{}` defined in {} and {}",
                            String::from_utf8_lossy(name),
                            objects[first].name,
                            objects[object_index].name
                        )));
                    }
                }
            }
        }
        local_rvas.push(local);
    }
    add_synthetic_definitions(
        &mut definitions,
        prepared,
        !options.stdcall.msvc || options.stdcall.mingw,
        options.gnu_ld,
    );
    let mut symbols = Symbols {
        unresolved: FxHashSet::default(),
        local_import_publics: Vec::new(),
        alias_publics,
        absolutes,
        definitions,
        local_rvas,
        public_sources: collect_publics.then(|| duplicates.into_iter().map(|(_, publics)| publics).collect()),
        warnings,
    };
    if let Some(command) = command {
        let names: Vec<&[u8]> = if command.symbols.len() <= symbols.definitions.len() {
            command.symbols.iter().map(|symbol| command.symbol_name(symbol)).collect()
        } else {
            symbols
                .definitions
                .entries()
                .filter_map(|(name, _)| {
                    (symbols.absolutes.contains_key(name)
                        && command_names
                            .get_or_init(|| command.symbols.iter().map(|s| command.symbol_name(s)).collect())
                            .contains(name))
                    .then_some(name)
                })
                .collect()
        };
        for name in names {
            if let Some(previous) = symbols.definitions.remove(name)
                && let Some((object, index)) = previous.source()
            {
                symbols.local_rvas[object][index] = NO_RVA;
                symbols.public_sources = None;
            }
        }
    }
    before_aliases(&mut symbols)?;
    resolve_local_weak_aliases(
        objects,
        prepared,
        &symbols.local_rvas,
        &mut symbols.definitions,
        &mut symbols.absolutes,
    );
    resolve_aliases(&mut symbols.definitions, &mut symbols.absolutes, prepared);
    if collect_aliases {
        let roots = std::iter::once(options.entry.as_bytes())
            .chain(prepared.forced_symbols.iter().copied())
            .chain(prepared.export_requests.iter().map(|request| request.target.as_slice()));
        for root in roots {
            if let Some((&name, _)) = prepared.alternate_by_source.get_key_value(root) {
                symbols.alias_publics.push(name);
            }
        }
        symbols.alias_publics.retain(|name| {
            symbols
                .definitions
                .get(name)
                .and_then(|d| d.source())
                .is_some_and(|(oi, si)| objects[oi].symbol_name(&objects[oi].symbols[si]) != *name)
        });
        symbols.alias_publics.sort_unstable();
        symbols.alias_publics.dedup();
    }
    for &name in &prepared.forced_symbols {
        if !symbols.definitions.contains_key(name)
            && !symbols.absolutes.contains_key(name)
            && !prepared.forced_imports.contains(name)
            && !is_image_base_alias(name, prepared)
        {
            let message = format!("undefined symbol `{}` forced by /INCLUDE", String::from_utf8_lossy(name));
            if !options.force_unresolved {
                return Err(bald_error::resolution(message));
            }
            symbols.warnings.push(message.into());
            symbols.absolutes.insert(name, 0);
        }
    }
    Ok(symbols)
}

// Header addresses have no output section and therefore no Def entry.
// Only otherwise unresolved /INCLUDE roots need this bounded alias walk.
fn is_image_base_alias<'a>(mut name: &'a [u8], prepared: &Prepared<'a>) -> bool {
    for _ in 0..=prepared.coff_weak_by_source.len() + prepared.alternate_by_source.len() {
        if name == b"__ImageBase" {
            return true;
        }
        let Some(&next) = prepared.coff_weak_by_source.get(name).or_else(|| prepared.alternate_by_source.get(name))
        else {
            break;
        };
        name = next;
    }
    false
}

fn add_synthetic_definitions<'a>(definitions: &mut NameMap<'a, Def>, prepared: &Prepared<'a>, mingw: bool, gnu: bool) {
    // CRTs reference the bounds even when auto-import is disabled. LLD has
    // reserved an empty data home; GNU may alias the first section instead.
    // Preserve input-provided bounds for that GNU fallback.
    let bounds = mingw
        .then(|| prepared.runtime_pseudo_reloc.or_else(|| prepared.order.first().map(|&out| (out, 0, 0))))
        .flatten();
    if let Some((out, offset, size)) = bounds {
        let start = prepared.outsecs[out.index()].rva + offset;
        // Both the 64-bit C spelling and i386's, with its leading underscore.
        for (name, rva) in [
            (b"__RUNTIME_PSEUDO_RELOC_LIST__".as_slice(), start),
            (b"___RUNTIME_PSEUDO_RELOC_LIST__".as_slice(), start),
            (b"__RUNTIME_PSEUDO_RELOC_LIST_END__".as_slice(), start + size),
            (b"___RUNTIME_PSEUDO_RELOC_LIST_END__".as_slice(), start + size),
        ] {
            if !gnu && !prepared.i386 && name.starts_with(b"___") {
                continue;
            }
            if prepared.runtime_pseudo_reloc.is_some() {
                definitions.insert(name, Def::synthetic(rva, out));
            } else {
                definitions.insert_if_absent(name, Def::synthetic(rva, out));
            }
        }
    }
    if let Some(common) = prepared.common_out {
        let base = prepared.outsecs[common.index()].rva;
        for (name, offset) in &prepared.common_place {
            definitions.insert_if_absent(name, Def::synthetic(base + offset, common));
        }
    }
    for (name, out) in [
        (b"__CTOR_LIST__".as_slice(), prepared.ctor_list_out),
        (b"__DTOR_LIST__".as_slice(), prepared.dtor_list_out),
        (b"___CTOR_LIST__".as_slice(), prepared.ctor_list_out),
        (b"___DTOR_LIST__".as_slice(), prepared.dtor_list_out),
    ] {
        if !gnu && !prepared.i386 && name.starts_with(b"___") {
            continue;
        }
        // The linker's list wins over an input's (see GNU ld's script).
        if let Some(out) = out {
            definitions.insert(name, Def::synthetic(prepared.outsecs[out.index()].rva, out));
        }
    }
}

fn resolve_local_weak_aliases<'a>(
    objects: &'a [CoffObject<'a>],
    prepared: &Prepared<'a>,
    locals: &[Vec<u64>],
    definitions: &mut NameMap<'a, Def>,
    absolutes: &mut FxHashMap<&'a [u8], u64>,
) {
    for alias in &prepared.local_weak {
        let name = alias.name;
        if name == b"__ImageBase" || definitions.contains_key(name) || absolutes.contains_key(name) {
            continue;
        }
        let oi = alias.object;
        let id = alias.target;
        let fallback = &objects[oi].symbols[id.index()];
        if fallback.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
            continue;
        }
        if fallback.section_number == bald_coff_types::IMAGE_SYM_ABSOLUTE {
            absolutes.insert(name, u64::from(fallback.value));
        } else if fallback.section_number > 0 {
            let rva = locals[oi][id.index()];
            if rva != NO_RVA {
                let placement = prepared.placements[oi][fallback.section_number as usize - 1];
                definitions.insert(name, Def::from_input(rva, placement.out, oi, id.index()));
            }
        }
    }
}

fn resolve_aliases<'a>(
    definitions: &mut NameMap<'a, Def>,
    absolutes: &mut FxHashMap<&'a [u8], u64>,
    prepared: &Prepared<'a>,
) {
    // Ordinary images have no input absolute definitions. Keep their existing
    // alias path, without extra per-alias hash lookups or allocations.
    if !absolutes.is_empty() {
        resolve_absolute_aliases(
            definitions,
            absolutes,
            &prepared.weak_aliases,
            &prepared.directive_aliases,
            &prepared.coff_weak_by_source,
        );
        return;
    }
    loop {
        let before = definitions.len();
        for &(name, fallback) in &prepared.weak_aliases {
            if name != b"__ImageBase"
                && !definitions.contains_key(name)
                && let Some(definition) = definitions.get(fallback).copied()
            {
                definitions.insert(name, definition);
            }
        }
        for &(from, to) in &prepared.directive_aliases {
            if !definitions.contains_key(from)
                && !prepared.coff_weak_by_source.contains_key(from)
                && let Some(target) = definitions.get(to).copied()
            {
                definitions.insert(from, target);
            }
        }
        if definitions.len() == before {
            break;
        }
    }
}

/// Resolve COFF weak and alternate names while preserving strong absolute bindings.
pub fn resolve_absolute_aliases<'a>(
    definitions: &mut NameMap<'a, Def>,
    absolutes: &mut FxHashMap<&'a [u8], u64>,
    weak: &[(&'a [u8], &'a [u8])],
    alternate: &[(&'a [u8], &'a [u8])],
    coff_weak: &FxHashMap<&'a [u8], &'a [u8]>,
) {
    loop {
        let before = definitions.len() + absolutes.len();
        let eligible = alternate.iter().filter(|(name, _)| !coff_weak.contains_key(name));
        for &(name, fallback) in weak.iter().chain(eligible) {
            if name == b"__ImageBase" || definitions.contains_key(name) || absolutes.contains_key(name) {
                continue;
            }
            if let Some(definition) = definitions.get(fallback).copied() {
                definitions.insert(name, definition);
            } else if let Some(value) = absolutes.get(fallback).copied() {
                absolutes.insert(name, value);
            }
        }
        if definitions.len() + absolutes.len() == before {
            break;
        }
    }
}

pub fn import_addresses(prepared: &Prepared<'_>) -> ImportAddresses {
    let idata_rva = prepared.idata_section.map(|section| prepared.outsecs[section.id().index()].rva).unwrap_or(0);
    let mut slots: FxHashMap<BString, u64> =
        prepared.idata_plan.slot_off.iter().map(|(name, &offset)| (name.clone(), idata_rva + offset)).collect();
    if let Some(layout) = prepared.delay_layout {
        let rva = prepared.outsecs[layout.writable.index()].rva + layout.writable_off;
        slots.extend(prepared.delay_plan.slots.iter().map(|(name, offset)| (name.clone(), rva + offset)));
    }
    let thunks = prepared.text_idx.map_or_else(FxHashMap::default, |text| {
        prepared
            .thunk_syms
            .iter()
            .enumerate()
            .map(|(index, name)| {
                (
                    name.clone(),
                    prepared.outsecs[text.index()].rva + prepared.thunk_base + prepared.thunk_offset(index).unwrap(),
                )
            })
            .collect()
    });
    ImportAddresses { idata_rva, slots, thunks }
}
