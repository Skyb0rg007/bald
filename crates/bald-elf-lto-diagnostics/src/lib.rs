//! Diagnose surviving IR and wrapper demands without changing generated bindings.
#![forbid(unsafe_code)]
use anyhow::Result;
use bald_args_elf::{UndefAction, Unresolved};
use bald_resolve_types::{Definition, DynamicSource, Resolution};

pub struct Policy<'a> {
    pub lld: bool,
    pub unresolved: Unresolved,
    pub action: UndefAction,
    pub shared: bool,
    pub no_undefined: bool,
    pub ignored: &'a [String],
}
pub fn check(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    resolution: &Resolution<'_>,
    files: &[bald_input_types::FileRef<'_>],
    names: &[bald_script_name::Name],
    discarded: Option<&[Option<Vec<bool>>]>,
    policy: Policy<'_>,
) -> Result<()> {
    if names.is_empty()
        || matches!(policy.unresolved, Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles)
        || (policy.shared && !policy.no_undefined && policy.unresolved == Unresolved::Default)
    {
        return Ok(());
    }
    let live_sources = if let Some(discarded) = discarded.filter(|_| !policy.lld) {
        let wanted: rustc_hash::FxHashSet<_> = names.iter().filter_map(|name| resolution.lookup_idx(name.as_bytes()))
            .filter(|id| matches!(resolution.globals[id.index()].def, Definition::WeakUndef | Definition::DeferredUndef)
                || matches!(resolution.globals[id.index()].def, Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED)).collect();
        if wanted.is_empty() {
            return Ok(());
        }
        let mut sources = rustc_hash::FxHashMap::default();
        'inputs: for (fi, file) in files.iter().enumerate() {
            for section in 0..file.sections.len() {
                if discarded[fi].as_ref().is_some_and(|mask| mask[section]) {
                    continue;
                }
                for rela in file.relas_for(section)? {
                    let si = rela.sym() as usize;
                    let Some(at) = si.checked_sub(file.first_global) else {
                        continue;
                    };
                    let Some(&id) = resolution.file_globals[fi].get(at) else {
                        continue;
                    };
                    if wanted.contains(&id) && file.symbols[si].is_undef() {
                        sources.entry(id).or_insert(file.name);
                        if sources.len() == wanted.len() {
                            break 'inputs;
                        }
                    }
                }
            }
        }
        Some(sources)
    } else {
        None
    };
    let mut errors = Vec::new();
    for name in names {
        let Some(id) = resolution.lookup_idx(name.as_bytes()) else {
            continue;
        };
        let global = &resolution.globals[id.index()];
        if !matches!(global.def, Definition::WeakUndef | Definition::DeferredUndef)
            && !matches!(global.def, Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED)
        {
            continue;
        }
        if policy.ignored.iter().any(|ignored| ignored.as_bytes() == name.as_bytes()) {
            continue;
        }
        let source = if let Some(sources) = &live_sources {
            sources.get(&id).copied()
        } else {
            files
                .iter()
                .find(|file| {
                    file.symbols[file.first_global..]
                        .iter()
                        .any(|symbol| symbol.is_undef() && file.sym_name(symbol) == name.as_bytes())
                })
                .map(|file| file.name)
        };
        if !policy.lld && source.is_none() {
            continue;
        }
        let source = source.unwrap_or("claimed IR");
        let message = format!(
            "undefined symbol: {} (strong reference from claimed IR)\n>>> referenced by {source}",
            diagnostics.symbol(name.as_bytes())
        );
        match policy.action {
            UndefAction::Fail => errors.push(message),
            UndefAction::Warn => diagnostics.warn(format_args!("{message}")),
            UndefAction::ReportOnly => eprintln!("bald: error: {message}"),
        }
    }
    errors.sort();
    errors.dedup();
    if !errors.is_empty() {
        return Err(bald_error::implementation::message(diagnostics.apply_error_limit(errors).join("\n")));
    }
    Ok(())
}
