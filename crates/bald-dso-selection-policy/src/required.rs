use bald_args_diagnostics::Diagnostics;
use bald_args_elf::ElfArgs;
use bald_resolve_types::{Definition, Resolution};
use std::fmt::Write;

use bald_dynamic::SharedObject;
use bald_input_types::DsoId;
use std::sync::Mutex;

/// Defer the entire list when one name depends on a retained DSO or the final
/// ELF headers. This preserves diagnostic order even across a layout retry.
pub struct RequiredSymbols<'a> {
    pub names: &'a [String],
    providers: Option<Mutex<Vec<DsoId>>>,
    automatic_header: bool,
}

impl<'a> RequiredSymbols<'a> {
    pub fn new(elf: &'a ElfArgs, dsos: &[SharedObject<'_>]) -> Self {
        let names = &elf.dynamic.require_defined;
        let header = names.iter().any(|name| name == "__ehdr_start");
        let late = !elf.output_kind.is_relocatable()
            && (header || names.iter().any(|name| dsos.iter().any(|dso| dso.defs.contains_key(name.as_bytes()))));
        Self { names, providers: late.then(Mutex::default), automatic_header: header && !explicit_header(elf) }
    }

    pub fn early(&self) -> &[String] {
        if self.providers.is_none() { self.names } else { &[] }
    }

    pub fn providers(&self) -> Option<&Mutex<Vec<DsoId>>> {
        self.providers.as_ref()
    }

    pub fn finish(
        &self,
        resolution: &Resolution<'_>,
        dsos: &[SharedObject<'_>],
        diag: &Diagnostics,
    ) -> Result<(), String> {
        if let Some(providers) = &self.providers {
            let used = providers.lock().unwrap();
            check(
                self.names,
                resolution,
                self.automatic_header,
                |name| used.iter().any(|id| dsos[id.index()].defs.contains_key(name)),
                diag,
            )?;
        }
        Ok(())
    }
}

/// A script or --defsym takes precedence over the automatic ELF header anchor.
pub fn explicit_header(elf: &ElfArgs) -> bool {
    elf.dynamic.defsyms.iter().any(|(name, _)| name == "__ehdr_start")
        || elf.dynamic.defsym_aliases.iter().any(|(name, _)| name == "__ehdr_start")
        || elf
            .script
            .script_sections
            .as_ref()
            .is_some_and(|s| s.effective_assignments().any(|a| a.name.as_bytes() == b"__ehdr_start"))
}

/// GNU prepends each --require-defined occurrence to its list. Missing roots
/// are errors even when ordinary undefined references are only warnings.
fn visit_missing<'a>(
    required: impl DoubleEndedIterator<Item = &'a str>,
    mut defined: impl FnMut(&str) -> bool,
    keep_output: bool,
    mut report: impl FnMut(&'a str),
) -> bool {
    let mut accepted = true;
    for name in required.rev() {
        if !defined(name) {
            report(name);
            accepted = keep_output;
        }
    }
    accepted
}

fn satisfied(definition: Option<Definition>, retained_provider: impl FnOnce() -> bool) -> bool {
    match definition {
        Some(Definition::Dynamic { .. }) => retained_provider(),
        None | Some(Definition::WeakUndef | Definition::DeferredUndef) => false,
        Some(
            Definition::Section(_)
            | Definition::Common { .. }
            | Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::DiscardedCommon { .. },
        ) => true,
    }
}

/// Check all occurrences against the definitions available to this output.
pub fn check(
    names: &[String],
    resolution: &Resolution<'_>,
    automatic_header: bool,
    mut dynamic_provider: impl FnMut(&[u8]) -> bool,
    diagnostics: &Diagnostics,
) -> Result<(), String> {
    if names.is_empty() {
        return Ok(());
    }
    let keep = diagnostics.recovering_errors();
    let mut errors = String::new();
    let accepted = visit_missing(
        names.iter().map(String::as_str),
        |name| {
            let def = resolution.lookup(name.as_bytes()).map(|global| global.def);
            // GNU checks this requirement before installing its automatic anchor.
            !(automatic_header && name == "__ehdr_start" && matches!(def, Some(Definition::LinkerDefined)))
                && satisfied(def, || dynamic_provider(name.as_bytes()))
        },
        keep,
        |name| {
            if keep {
                diagnostics.recovered_error(format_args!("required symbol `{name}' not defined"));
            } else {
                if !errors.is_empty() {
                    errors.push('\n');
                }
                write!(errors, "required symbol `{name}' not defined").unwrap();
            }
        },
    );
    if accepted { Ok(()) } else { Err(errors) }
}
