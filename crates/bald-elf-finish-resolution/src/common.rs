//! `--warn-common`: the merges of tentative definitions GNU ld reports.

use rayon::prelude::*;

use bald_input_types::{FileRef, GlobalId};
use bald_resolve_types::{Definition, Resolution};

/// Warn, as ld does, where a common symbol met another common symbol or was
/// overridden by a real definition. Runs only when asked for.
pub(crate) fn warn_common(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
) {
    let mut commons: Vec<GlobalId> = files
        .par_iter()
        .enumerate()
        .flat_map_iter(|(file, object)| {
            let globals = &resolution.file_globals[file];
            object.symbols[object.first_global.min(object.symbols.len())..]
                .iter()
                .zip(globals.iter())
                .filter(|(symbol, _)| symbol.is_common())
                .map(|(_, &global)| global)
                .collect::<Vec<_>>()
        })
        .collect();
    commons.par_sort_unstable();
    let mut messages = Vec::new();
    for run in commons.chunk_by(|a, b| a == b) {
        let global = &resolution.globals[run[0].index()];
        let name = diagnostics.symbol(global.name);
        if matches!(global.def, Definition::Section(_)) {
            messages.push(format!("common of `{name}' overridden by definition"));
        } else if run.len() > 1 {
            messages.push(format!("multiple common of `{name}'"));
        }
    }
    messages.sort_unstable();
    for message in messages {
        diagnostics.warn(format_args!("{message}"));
    }
}
