//! Classify symbols which a symbol ordering file cannot place.
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_layout_placement::Placement;
use bald_resolve_types::{Definition, Resolution};
pub fn warn(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    (files, dsos, placements): (&[FileRef<'_>], &[SharedObject<'_>], &[&mut [Placement]]),
    resolution: &Resolution<'_>,
    (name, found, lld): (&[u8], bool, bool),
) {
    let text = String::from_utf8_lossy(name);
    if !lld {
        if !found {
            diagnostics.warn(format_args!("symbol ordering file: no section defines `{text}`"));
        }
        return;
    }
    match resolution.lookup(name).map(|g| g.def) {
        Some(Definition::Section(id)) => {
            let file = files[id.file.index()];
            if let Some(section) = file.sym_real_section(id.sym.index()) {
                if placements[id.file.index()][section.index()].out_sec.output_section().is_none() {
                    diagnostics.warn(format_args!("{}: unable to order discarded symbol: {text}", file.name));
                }
            } else {
                diagnostics.warn(format_args!("{}: unable to order absolute symbol: {text}", file.name));
            }
        }
        Some(Definition::Absolute { .. } | Definition::LinkerDefined) => {
            diagnostics.warn(format_args!("unable to order absolute symbol: {text}"));
        }
        Some(Definition::Dynamic { source, .. }) if source.dso().is_some() => {
            let dso = &dsos[source.dso().unwrap().index()];
            diagnostics.warn(format_args!("{}: unable to order shared symbol: {text}", dso.name));
        }
        Some(Definition::WeakUndef | Definition::DeferredUndef | Definition::Dynamic { .. }) => {
            // lld names the file that first referred to the symbol.
            let referrer = files.iter().find(|file| {
                file.symbols
                    .iter()
                    .skip(file.first_global)
                    .any(|symbol| symbol.is_undef() && file.sym_name(symbol) == name)
            });
            match referrer {
                Some(file) => diagnostics.warn(format_args!("{}: unable to order undefined symbol: {text}", file.name)),
                None => diagnostics.warn(format_args!("unable to order undefined symbol: {text}")),
            }
        }
        Some(Definition::DiscardedCommon { .. }) => {
            diagnostics.warn(format_args!("unable to order discarded symbol: {text}"));
        }
        None if !found => match dsos.iter().find(|dso| dso.defs.contains_key(name)) {
            Some(dso) => diagnostics.warn(format_args!("{}: unable to order shared symbol: {text}", dso.name)),
            None => diagnostics.warn(format_args!("symbol ordering file: no such symbol: {text}")),
        },
        Some(Definition::Common { .. }) | None => {}
    }
}
