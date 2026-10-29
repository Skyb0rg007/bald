//! Defer static selective-export qualification until a collected candidate exists.
use anyhow::Result;
use bald_input_types::{FileRef, SectionFold};
use bald_resolve_types::Resolution;

pub fn check<'link>(
    scan: &mut bald_layout_dyn_scan::ScanPrepare,
    (files, dsos): (&[FileRef<'link>], &[bald_dynamic::SharedObject<'link>]),
    resolution: &Resolution<'link>,
    (discarded, folds): (&[Option<Vec<bool>>], &[SectionFold]),
    (gc, dynamic): (bool, &bald_layout_dyn::DynamicOptions<'_>),
) -> Result<()> {
    scan.check_collected_exports(
        files,
        resolution,
        discarded,
        folds,
        (gc, dynamic.scan.prepare),
        || {
            let output = &dynamic.output;
            if output.lld
                || output.shared
                || output.pie
                || output.pie_loader
                || output.force_dynamic
            {
                return Ok(false);
            }
            if dsos.is_empty() {
                return Ok(true);
            }
            // GNU dependency decisions precede GC. Reuse the same selector and
            // its recorded strong-reference chronology only on this cold path.
            let materialized = dynamic.selection.order.materialize();
            let selection = bald_layout_dyn_select::SelectionOptions {
                order: dynamic.selection.order.materialized(&materialized),
                ..dynamic.selection
            };
            let (needed, _) = bald_layout_dyn_select::selection::select_needed(
                files,
                dsos,
                resolution,
                selection,
                &bald_layout_dyn_select::ImportFlags::default(),
                &[],
                &[],
            )?;
            Ok(needed.is_empty())
        },
    )
}
