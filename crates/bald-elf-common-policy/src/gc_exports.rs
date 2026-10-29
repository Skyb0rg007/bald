//! GNU selective exports root storage only if the executable is dynamic.
use anyhow::Result;
use bald_input_types::FileRef;
use bald_layout_dyn_select::{ImportFlags, SelectionOptions, UnresolvedPolicy};
use bald_layout_options::Options;
use bald_resolve_types::Resolution;
use bald_version_script::DynamicList;

#[derive(Clone, Copy)]
pub struct Roots<'a> {
    pub keep_exported: bool,
    pub dynamic_list: Option<&'a DynamicList>,
}

/// Reuse the final dependency policy with GNU's pre-GC strong references.
/// The ordinary no-list path neither scans symbols nor allocates selection state.
pub fn roots<'a, 'link>(
    options: Option<&'a Options<'a>>,
    files: &[FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
    keep_exported: bool,
) -> Result<Roots<'a>> {
    let Some(options) = options else {
        return Ok(Roots {
            keep_exported,
            dynamic_list: None,
        });
    };
    let active = !options.image.relocatable
        && (options.dynamic.lld_exports
            || options.image.shared
            || options.image.pie
            || options.dynamic.interp.is_empty()
            || dsos.iter().any(|dso| !dso.as_needed)
            || !dsos.is_empty() && needed(options, files, dsos, resolution)?);
    Ok(Roots {
        keep_exported: keep_exported && active,
        dynamic_list: active.then_some(options.symbols.dynamic_list).flatten(),
    })
}

fn needed<'link>(
    options: &Options<'_>,
    files: &[FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
) -> Result<bool> {
    let order = bald_dso_selection_policy::order::InputOrder {
        positional: options.dynamic.positional_input_order,
        file_positions: options.dynamic.file_input_indices,
        dso_positions: options.dynamic.dso_input_indices,
        arrivals: options.dynamic.input_arrivals,
    };
    let materialized = order.materialize();
    let (used, _) = bald_layout_dyn_select::selection::select_needed(
        files,
        dsos,
        resolution,
        SelectionOptions {
            order: order.materialized(&materialized),
            gc_sections: true,
            lld: false,
            undefined_glob: &[],
            require_defined: &[],
            // This probe decides presence, not diagnostics. The ordinary final
            // selector retains its full unresolved/version checks after GC.
            unresolved: UnresolvedPolicy {
                shared: true,
                no_undefined: false,
                unresolved: bald_args_elf::Unresolved::IgnoreAll,
                allow_shlib_undefined: true,
            },
        },
        &ImportFlags::default(),
        &[],
        &[],
    )?;
    Ok(!used.is_empty())
}
