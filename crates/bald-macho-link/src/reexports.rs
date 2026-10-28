//! What the command line asks of the dylibs: the names `-u` and the
//! export lists name are imports even if no object refers to them, as ld64
//! and ld64.lld list them, and a dylib re-exports the imports
//! `-reexported_symbols_list` or an export list names, as ld64 does.

use anyhow::{Result, bail};
use bald_macho_core::{Def, MachoOpts, OutputMode};
use bald_macho_ids::DylibOrdinal;
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable};
use bald_symbol_pattern::bytes::BytePattern;
use rustc_hash::{FxHashMap, FxHashSet};

pub(crate) struct Request<'a> {
    pub opts: &'a MachoOpts<'a>,
    pub mode: OutputMode,
    pub objects: &'a [MachoObject<'a>],
    pub names: &'a NameTable<'a>,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub commons: &'a FxHashMap<NameId, bald_macho_link_synthetics::common::Definition>,
    pub import_aliases: &'a FxHashMap<NameId, NameId>,
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
}

/// Add the command line's dylib names to `imports`, and return the imports
/// the output re-exports.
pub(crate) fn plan<'a>(
    request: Request<'a>,
    imports: &mut FxHashSet<NameId>,
) -> Result<Vec<(NameId, NameId)>> {
    let Request {
        opts,
        mode,
        objects,
        names,
        globals,
        commons,
        import_ordinal,
        import_aliases,
    } = request;
    let reexported = opts.reexported_symbols;
    if opts.undefined.is_empty()
        && reexported.is_none()
        && opts.exported_symbols.is_none()
        && import_aliases.is_empty()
    {
        return Ok(Vec::new());
    }
    let canonical = |id: &NameId| import_aliases.get(id).copied().unwrap_or(*id);
    let from_dylib = |id: &NameId| {
        !globals.contains_key(id)
            && !commons.contains_key(id)
            && import_ordinal
                .get(&canonical(id))
                .is_some_and(|ordinal| ordinal.raw() > 0)
    };
    let plain = |patterns: Option<&'a [BytePattern]>| {
        (patterns.into_iter().flatten())
            .filter(|name| !name.bytes().any(|byte| b"*?[".contains(&byte)))
    };
    for name in plain(reexported) {
        match names.find(name.as_bytes()) {
            Some(id) if from_dylib(&id) => {}
            Some(id) if globals.contains_key(&id) => {
                let from = match globals[&id] {
                    Def::Section { obj, .. } => objects[obj.index()].name.as_str(),
                    Def::Common { .. } | Def::Absolute { .. } => "the linker",
                };
                bail!("requested re-export symbol {name} is not from a dylib, but from {from}");
            }
            _ => bail!("undefined symbol {name}, referenced from -reexported_symbols_list"),
        }
    }
    let listed = (opts.undefined.iter().map(String::as_bytes))
        .chain(plain(opts.exported_symbols).map(BytePattern::as_bytes))
        .chain(plain(reexported).map(BytePattern::as_bytes));
    for name in listed {
        if let Some(id) = names.find(name).filter(from_dylib) {
            imports.insert(canonical(&id));
        }
    }
    // ld64 re-exports single symbols only from a dylib.
    if mode != OutputMode::Dylib
        || (reexported.is_none() && opts.exported_symbols.is_none() && import_aliases.is_empty())
    {
        return Ok(Vec::new());
    }
    let reexported_index = reexported.map(bald_symbol_pattern::bytes::PatternSet::new);
    let exported_index = opts
        .exported_symbols
        .map(bald_symbol_pattern::bytes::PatternSet::new);
    let unexported_index = opts
        .unexported_symbols
        .map(bald_symbol_pattern::bytes::PatternSet::new);
    if reexported
        .into_iter()
        .chain(opts.exported_symbols)
        .flatten()
        .any(|name| name.bytes().any(|byte| b"*?[".contains(&byte)))
    {
        for id in import_ordinal.keys().filter(|id| from_dylib(id)) {
            let name = &names[*id];
            if reexported_index.as_ref().is_some_and(|p| p.matches(name))
                || exported_index.as_ref().is_some_and(|p| p.matches(name))
                    && !unexported_index.as_ref().is_some_and(|p| p.matches(name))
            {
                imports.insert(*id);
            }
        }
    }
    let mut reexports: Vec<(NameId, NameId)> = (imports.iter().copied())
        .filter(|id| from_dylib(id))
        .filter(|&id| {
            let name = &names[id];
            reexported_index
                .as_ref()
                .is_some_and(|patterns| patterns.matches(name))
                || (exported_index.as_ref()).is_some_and(|patterns| patterns.matches(name))
                    && !(unexported_index.as_ref()).is_some_and(|patterns| patterns.matches(name))
        })
        .map(|id| (id, id))
        .collect();
    for (&alias, &target) in import_aliases {
        if !from_dylib(&alias) {
            continue;
        }
        let name = &names[alias];
        if reexported_index.as_ref().is_some_and(|p| p.matches(name))
            || (exported_index.as_ref().is_none_or(|p| p.matches(name))
                && !unexported_index.as_ref().is_some_and(|p| p.matches(name)))
        {
            imports.insert(target);
            reexports.push((alias, target));
        }
    }
    reexports.sort_unstable_by_key(|(id, _)| id.index());
    Ok(reexports)
}
