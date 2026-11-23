//! Relocation targets nothing resolves, found before relocations apply.

use anyhow::{Result, bail};
use bald_coff::CoffObject;
use bald_coff_archive::{IMPORT_TYPE_CODE, ShortImport};
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_image_layout::symbols::{ImportAddresses, Symbols};
use bald_pe_resolve_target::{DiscardedLocal, RelocTargetContext, resolve_name, resolve_target};
use bald_pe_write_prepare::Prepared;
use bstr::BString;
use rayon::prelude::*;
use rustc_hash::FxHashSet;

/// Own option-root spellings separately from the mutable output-section plan.
/// Only /FORCE needs to retain these additional absolute-zero definitions.
pub fn roots(prepared: &Prepared<'_>, entry: Option<&str>, force: bool) -> Vec<BString> {
    if !force {
        return Vec::new();
    }
    entry
        .into_iter()
        .map(BString::from)
        .chain(prepared.export_requests.iter().filter(|r| !r.forwarder).map(|r| r.target.clone()))
        .chain(prepared.dropped_exports.iter().map(|(_, target)| target.clone()))
        .collect()
}

/// Report the relocation targets no definition, import or alias resolves.
/// Live sections' references are checked as relocations apply; this checks
/// them only for `force` (`/FORCE:UNRESOLVED`), which warns and defines each
/// as absolute zero, as lld-link does. An lld-link-style link (`lld_link`)
/// checks the COMDATs /OPT:REF collected as well: lld-link resolves symbols
/// before it collects anything, so what such a COMDAT refers to must be
/// defined too, there or in another collected COMDAT, or imported from
/// `library_imports` (which a collected COMDAT's reference alone gives no
/// import entry). Call it once every linker-defined symbol is defined.
pub fn report<'a>(
    objects: &'a [CoffObject<'a>],
    prepared: &Prepared<'a>,
    symbols: &mut Symbols<'a>,
    (imports, library_imports): (&ImportAddresses, &[ShortImport]),
    (force, lld_link, gnu, mingw): (bool, bool, bool, bool),
    roots: &'a [BString],
    warnings: &mut Vec<String>,
) -> Result<()> {
    if !force && !lld_link {
        return Ok(());
    }
    let scan = (force, lld_link, mingw);
    // Like lld-link, report every missing name, not just the first.
    let mut errors = Vec::new();
    for (name, object) in unresolved(objects, prepared, symbols, (imports, library_imports), scan) {
        let message = format!(
            "undefined symbol `{}` referenced by {}",
            bald_pe_names::diagnostic_symbol(name, prepared.i386, gnu && prepared.demangle),
            objects[object].name
        );
        if !force {
            errors.push(message);
            continue;
        }
        warnings.push(message);
        // Keep missing names separate: every u64, including MAX, is a valid absolute.
        symbols.unresolved.insert(name);
        // GNU BFD binds a missing relocation to the source output section.
        symbols.absolutes.insert(name, if gnu { u64::MAX } else { 0 });
    }
    if !errors.is_empty() {
        bail!("{}", errors.join("\n"));
    }
    if force {
        // These undefined references originate in options, so an object's
        // relocation or symbol table need not mention them at all.
        let context = RelocTargetContext {
            objects: &[],
            absolutes: &symbols.absolutes,
            unresolved: &symbols.unresolved,
            definitions: &symbols.definitions,
            alternate_names: &prepared.alternate_by_source,
            coff_weak: &prepared.coff_weak_by_source,
            local_rvas: &[],
            placements: &[],
            import_slot_rvas: &imports.slots,
            thunk_rvas: &imports.thunks,
        };
        let missing: FxHashSet<_> =
            roots.iter().map(|s| s.as_slice()).filter(|name| resolve_name(name, &context, || None).is_err()).collect();
        let mut missing: Vec<_> = missing.into_iter().collect();
        missing.sort_unstable();
        for name in missing {
            warnings.push(format!(
                "undefined symbol `{}` referenced by <root>",
                bald_pe_names::diagnostic_symbol(name, prepared.i386, gnu && prepared.demangle)
            ));
            symbols.unresolved.insert(name);
            symbols.absolutes.insert(name, 0);
        }
    }
    Ok(())
}

/// Each unresolved target with the first object referencing it, in input
/// order, from the live sections and/or the collected COMDATs.
fn unresolved<'a>(
    objects: &'a [CoffObject<'a>],
    prepared: &Prepared<'a>,
    symbols: &Symbols<'a>,
    (imports, library_imports): (&ImportAddresses, &[ShortImport]),
    (live, collected, mingw): (bool, bool, bool),
) -> Vec<(&'a [u8], usize)> {
    let mut seen = FxHashSet::default();
    let mut missing = Vec::new();
    // A collected COMDAT's import references selected no import entry, but
    // resolve as the live ones would: through every import an import library
    // offers (at an address of no consequence, as the section is dropped).
    let collected_imports = std::sync::OnceLock::new();
    let collected_imports = || {
        collected_imports.get_or_init(|| {
            let mut slots = imports.slots.clone();
            let mut thunks = imports.thunks.clone();
            for import in library_imports {
                slots.entry(import.name.clone()).or_insert(0);
                if import.import_type == IMPORT_TYPE_CODE {
                    thunks.entry(import.name.clone()).or_insert(0);
                }
            }
            ImportAddresses { idata_rva: imports.idata_rva, slots, thunks }
        })
    };
    let collected_names: FxHashSet<&[u8]> = (objects.par_iter().enumerate())
        .filter(|_| collected)
        .flat_map_iter(|(object_index, object)| {
            let placements = &prepared.placements[object_index];
            (object.symbols.iter())
                .filter(|symbol| {
                    symbol.section_number > 0
                        && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (placements.get(symbol.section_number as usize - 1))
                            .is_some_and(|placement| placement.collected)
                })
                .map(|symbol| object.symbol_name(symbol))
        })
        .collect();
    // Every scanned relocation's target is resolved: in parallel per object
    // (Godot: 4.2M relocations serially), keeping the first-seen order.
    let failed: Vec<Vec<&[u8]>> = (objects.par_iter().enumerate())
        .map(|(object_index, object)| {
            let mut failed = Vec::new();
            for (section, placement) in prepared.placements[object_index].iter().enumerate() {
                let scanned =
                    if placement.dropped { collected && placement.collected } else { live && !placement.folded };
                if !scanned {
                    continue;
                }
                let imports = if placement.dropped { collected_imports() } else { imports };
                let context = RelocTargetContext {
                    objects,
                    absolutes: &symbols.absolutes,
                    unresolved: &symbols.unresolved,
                    definitions: &symbols.definitions,
                    alternate_names: &prepared.alternate_by_source,
                    coff_weak: &prepared.coff_weak_by_source,
                    local_rvas: &symbols.local_rvas[object_index],
                    placements: &prepared.placements[object_index],
                    import_slot_rvas: &imports.slots,
                    thunk_rvas: &imports.thunks,
                };
                for reloc in object.relocs(section) {
                    let Some(symbol) = object.symbols.get(reloc.symbol.index()) else {
                        continue;
                    };
                    if mingw
                        && bald_pe_resolve_target::absent_symbol(object, symbol, &prepared.placements[object_index])
                    {
                        continue;
                    }
                    // A collected COMDAT's own definitions have no address.
                    if placement.collected
                        && (symbol.section_number != 0 || collected_names.contains(object.symbol_name(symbol)))
                    {
                        continue;
                    }
                    if resolve_target(object, symbol, reloc.symbol, &context, DiscardedLocal::Winner).is_err() {
                        let name = object.symbol_name(symbol);
                        if placement.dropped && reaches_collected(name, prepared, &collected_names) {
                            continue;
                        }
                        failed.push(name);
                    }
                }
            }
            failed
        })
        .collect();
    for (object_index, names) in failed.into_iter().enumerate() {
        for name in names {
            if seen.insert(name) {
                missing.push((name, object_index));
            }
        }
    }
    // lld-link reports every undefined symbol its symbol table holds, as it
    // resolves symbols before it reads a relocation: one only a dropped
    // section (debug data, IMAGE_SCN_LNK_REMOVE) or no section names too.
    if collected {
        let library = collected_imports();
        let context = RelocTargetContext {
            objects: &[],
            absolutes: &symbols.absolutes,
            unresolved: &symbols.unresolved,
            definitions: &symbols.definitions,
            alternate_names: &prepared.alternate_by_source,
            coff_weak: &prepared.coff_weak_by_source,
            local_rvas: &[],
            placements: &[],
            import_slot_rvas: &library.slots,
            thunk_rvas: &library.thunks,
        };
        let undefined: Vec<Vec<&[u8]>> = objects
            .par_iter()
            .map(|object| {
                (object.symbols.iter())
                    .filter(|symbol| {
                        symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            && symbol.section_number == 0
                            && symbol.value == 0
                    })
                    .map(|symbol| object.symbol_name(symbol))
                    .filter(|name| {
                        !collected_names.contains(name)
                            && resolve_name(name, &context, || None).is_err()
                            && !reaches_collected(name, prepared, &collected_names)
                    })
                    .collect()
            })
            .collect();
        for (object_index, names) in undefined.into_iter().enumerate() {
            for name in names {
                if seen.insert(name) {
                    missing.push((name, object_index));
                }
            }
        }
    }
    missing
}

/// Whether `name`, which nothing live defines, still resolves in lld-link's
/// symbol table: to a collected COMDAT's definition directly, through a
/// weak external's default or `/ALTERNATENAME` chain, or as `__imp_X` with
/// X so defined (lld-link's local import). Checked only for a reference that
/// failed, so ordinary links never reach it.
fn reaches_collected(original: &[u8], prepared: &Prepared<'_>, collected_names: &FxHashSet<&[u8]>) -> bool {
    let defined = |name: &[u8]| {
        collected_names.contains(name)
            || name.strip_prefix(b"__imp_").is_some_and(|base| collected_names.contains(base))
    };
    let mut name = original;
    for _ in 0..=prepared.coff_weak_by_source.len() + prepared.alternate_by_source.len() {
        if defined(name) {
            return true;
        }
        match (prepared.coff_weak_by_source.get(name)).or_else(|| prepared.alternate_by_source.get(name)) {
            Some(&next) => name = next,
            None => return false,
        }
    }
    false
}
