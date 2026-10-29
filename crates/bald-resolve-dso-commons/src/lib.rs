//! Shared definitions can bind or enlarge regular COMMON storage.
mod lld;
mod replay;
mod simple;
use bald_dynamic::SharedObject;
use bald_input_types::FileRef;
use bald_resolve_types::Resolution;

pub struct CommonInputs<'a> {
    pub file_positions: &'a [usize],
    pub dso_positions: &'a [usize],
    pub discarded: &'a [Option<Vec<bool>>],
}

pub fn bind(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    input: &CommonInputs<'_>,
    lld: bool,
) -> anyhow::Result<()> {
    if lld {
        lld::grow(
            resolution,
            dsos,
            files,
            (input.file_positions, input.dso_positions, None),
        );
        return Ok(());
    }
    if simple::bind(resolution, dsos, files) {
        return Ok(());
    }
    replay::bind(resolution, dsos, files, input)
}

/// Settle COMMON storage and cache the same DSO nominations GC/exports consume.
pub fn finish(
    resolution: &mut Resolution<'_>,
    dsos: &[SharedObject<'_>],
    files: &[FileRef<'_>],
    input: CommonInputs<'_>,
    (lld, exports_all, needed): (bool, bool, &[SharedObject<'_>]),
    diagnostics: &bald_args_diagnostics::Diagnostics,
) -> anyhow::Result<()> {
    if resolution.has_common && !dsos.is_empty() {
        bind(resolution, dsos, files, &input, lld)?;
    }
    if !lld {
        let mut errors = Vec::new();
        bald_resolve_tls::diagnose_shared_tls(
            dsos,
            &resolution.globals,
            diagnostics,
            &mut errors,
            None,
        );
        if !errors.is_empty() && dsos.iter().any(|dso| dso.as_needed) {
            let kept = shared_selection(
                resolution,
                files,
                dsos,
                (input.file_positions, input.dso_positions),
            )?;
            errors.clear();
            bald_resolve_tls::diagnose_shared_tls(
                dsos,
                &resolution.globals,
                diagnostics,
                &mut errors,
                Some(&kept),
            );
        }
        if !errors.is_empty() {
            anyhow::bail!("{}", errors.join("\n"));
        }
    }
    let exports = bald_resolve_dso_exports::prepare(
        resolution,
        files,
        dsos,
        needed,
        (input.file_positions, input.dso_positions, None),
        (lld, exports_all, None),
        input.discarded,
    );
    if exports.is_err() && dsos.iter().any(|dso| dso.as_needed) {
        let kept = shared_selection(
            resolution,
            files,
            dsos,
            (input.file_positions, input.dso_positions),
        )?;
        bald_resolve_dso_exports::prepare(
            resolution,
            files,
            dsos,
            needed,
            (input.file_positions, input.dso_positions, None),
            (lld, exports_all, Some(&kept)),
            input.discarded,
        )?;
    } else {
        exports?;
    }
    Ok(())
}

fn shared_selection(
    resolution: &Resolution<'_>,
    files: &[FileRef<'_>],
    dsos: &[SharedObject<'_>],
    (file_positions, dso_positions): (&[usize], &[usize]),
) -> anyhow::Result<rustc_hash::FxHashSet<bald_input_types::DsoId>> {
    let selected = bald_layout_dyn_select::select_dynamic_inputs(
        files,
        dsos,
        resolution,
        bald_layout_dyn_select::SelectionOptions {
            undefined_glob: &[],
            require_defined: &[],
            gc_sections: false,
            order: bald_dso_selection_policy::order::InputOrder {
                positional: true,
                file_positions,
                dso_positions,
            },
            unresolved: bald_layout_dyn_select::UnresolvedPolicy {
                shared: true,
                no_undefined: false,
                unresolved: bald_args_elf::Unresolved::IgnoreAll,
                allow_shlib_undefined: true,
            },
            lld: false,
        },
        &bald_layout_dyn_select::ImportFlags::default(),
        &[],
        &resolution.strong_dynamic_references,
    )?;
    Ok(selected.used_dsos)
}
