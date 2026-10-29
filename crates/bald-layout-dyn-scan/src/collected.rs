//! Export GC qualification after both parallel preparations have completed.
use super::{ScanPrepare, ScanPrepareOptions};
use bald_input_types::{FileRef, SectionFold};
use bald_resolve_types::Resolution;
impl ScanPrepare {
    pub fn check_collected_exports(
        &mut self,
        files: &[FileRef],
        resolution: &Resolution,
        discarded: &[Option<Vec<bool>>],
        folds: &[SectionFold],
        (gc, opts): (bool, ScanPrepareOptions<'_>),
        static_output: impl FnMut() -> anyhow::Result<bool>,
    ) -> anyhow::Result<()> {
        if !gc || opts.shared || opts.export_dynamic {
            return Ok(());
        }
        bald_layout_dyn_common::collected::check(
            (&mut self.exports, &mut self.library_exports),
            files,
            resolution,
            discarded,
            folds,
            opts.dynamic_list.filter(|_| !opts.lld_exports),
            static_output,
        )
    }
}
