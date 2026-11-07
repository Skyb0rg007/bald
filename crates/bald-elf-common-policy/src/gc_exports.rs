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
        return Ok(Roots { keep_exported, dynamic_list: None });
    };
    let active = !options.image.relocatable
        && (options.dynamic.lld_exports
            || options.image.shared
            || options.image.pie
            || options.dynamic.interp.is_empty()
            || dsos.iter().any(|dso| !dso.as_needed)
            || !dsos.is_empty() && has_needed_libraries(options, files, dsos, resolution)?);
    Ok(Roots {
        keep_exported: keep_exported && active,
        dynamic_list: active.then_some(options.symbols.dynamic_list).flatten(),
    })
}

pub fn has_needed_libraries<'link>(
    options: &Options<'_>,
    files: &[FileRef<'link>],
    dsos: &[bald_dynamic::SharedObject<'link>],
    resolution: &Resolution<'link>,
) -> Result<bool> {
    let order = bald_dso_selection_policy::order::InputOrder {
        positional: options.dynamic.positional_input_order,
        file_positions: options.dynamic.file_input_indices,
        dso_positions: options.dynamic.dso_input_indices,
    };
    let used = bald_layout_dyn_select::selection::select_needed(
        files,
        dsos,
        resolution,
        SelectionOptions {
            script_facts: options.script.early_defined.map(Vec::as_slice),
            order,
            gc_sections: true,
            lld: false,
            undefined_glob: &[],
            require_defined: &[],
            // This probe decides presence, not diagnostics. The ordinary final
            // selector retains its full unresolved/version checks after GC.
            unresolved: UnresolvedPolicy {
                undef_action: bald_args_elf::UndefAction::Fail,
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
    Ok(!used.used_dsos.is_empty())
}

#[derive(Clone, Copy)]
pub struct GcOptions<'a> {
    pub lld: bool,
    pub relocatable: bool,
    pub enabled: bool,
    pub entry: &'a [u8],
    pub keep_exported: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_exports: Option<&'a bald_layout_options::Options<'a>>,
    /// `-z start-stop-gc`: no `__start_`/`__stop_` GC roots.
    pub start_stop_gc: bool,
    pub print_collected_sections: bool,
    pub collected_sections_file: Option<&'a std::path::Path>,
    pub script: Option<&'a bald_script_sections::Sections>,
    /// Symbols named by DT_INIT/DT_FINI, which must survive collection.
    pub roots: &'a [&'a str],
    /// GNU DT_NEEDED closure libraries whose names executables export too.
    pub needed: &'a [bald_dynamic::SharedObject<'a>],
}
#[cfg(target_pointer_width = "64")]
const _: [(); 96] = [(); std::mem::size_of::<GcOptions<'static>>()];

pub fn mark_inputs<'a, 'link>(
    options: GcOptions<'a>,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    discarded: &'a mut [Option<Vec<bool>>],
    undefined: &'a [bald_script_name::Name],
    dynamic_globals: &'a [Option<bald_input_types::GlobalId>],
    exports: Roots<'a>,
) -> bald_gc_mark::GcInputs<'a, 'link> {
    bald_gc_mark::GcInputs {
        lld: options.lld,
        relocatable: options.relocatable,
        files,
        resolution,
        discarded,
        entry: options.entry,
        undefined,
        header_roots: options.roots,
        keep_exported: exports.keep_exported,
        dynamic_globals,
        version_script: options.version_script,
        dynamic_list: exports.dynamic_list,
        start_stop_gc: options.start_stop_gc,
        script: options.script,
    }
}
