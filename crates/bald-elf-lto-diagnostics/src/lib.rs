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
    policy: Policy<'_>,
) -> Result<()> {
    if names.is_empty()
        || matches!(policy.unresolved, Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles)
        || (policy.shared && !policy.no_undefined && policy.unresolved == Unresolved::Default)
    {
        return Ok(());
    }
    let mut errors = Vec::new();
    for name in names {
        let Some(global) = resolution.lookup(name.as_bytes()) else {
            continue;
        };
        if !matches!(global.def, Definition::WeakUndef | Definition::DeferredUndef)
            && !matches!(global.def, Definition::Dynamic { source, .. } if source == DynamicSource::UNRESOLVED)
        {
            continue;
        }
        if policy.ignored.iter().any(|ignored| ignored.as_bytes() == name.as_bytes()) {
            continue;
        }
        let source = files
            .iter()
            .find(|file| {
                file.symbols[file.first_global..]
                    .iter()
                    .any(|symbol| symbol.is_undef() && file.sym_name(symbol) == name.as_bytes())
            })
            .map(|file| file.name);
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
