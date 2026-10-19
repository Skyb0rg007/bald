use anyhow::Result;
use bald_coff_archive as coff_archive;
use bald_pe_driver_lto::lto;
use bald_pe_extract_types::{ExportRoots, ExtractionCache, ParsedCoff};
pub mod auto_import;
pub mod stdcall;

/// Parse eager COFF objects and lazily extract the live members of every
/// archive currently in the PE input list. Kept separate from `bald_pe_driver::link` so
/// `/DEFAULTLIB:` discovery can append another archive and either reuse the
/// ordered result or restart against the enlarged stable byte store.
#[expect(
    clippy::too_many_arguments,
    reason = "each round of default-library discovery passes the whole input set"
)]
pub fn extract_coff_inputs<'a>(
    persistent: bald_input_cache_state::CacheRead<'_>,
    paths: &[std::path::PathBuf],
    datas: &[&'a [u8]],
    entry: &str,
    mut exports: ExportRoots<'_>,
    lazy: &[bool],
    cache: &mut ExtractionCache<'a>,
    lto: &mut lto::Lto<'_, 'a>,
    phase: &mut dyn FnMut(&str),
) -> Result<(Vec<ParsedCoff<'a>>, Vec<coff_archive::ShortImport>)> {
    match bald_pe_extract_load::prepare(paths, datas, entry, lazy, cache, lto, phase)? {
        bald_pe_extract_load::Prepared::Complete(objects, imports) => Ok((objects, imports)),
        bald_pe_extract_load::Prepared::Eager(objects) => {
            exports.i386 |= objects
                .iter()
                .any(|object| object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386);
            let policy = format!(
                "{entry}|{:?}|{}|{}|{}|{}|{lazy:?}|{}",
                exports.requests,
                exports.i386,
                exports.msvc,
                exports.mingw,
                exports.fixup,
                cache.eager_imports.len()
            );
            let retained = bald_pe_extraction_reuse::Plan::open(
                persistent,
                paths,
                datas,
                &objects,
                policy.as_bytes(),
                lazy,
                cache,
                lto,
            );
            if let Some(selected) = retained
                .as_ref()
                .and_then(|plan| plan.load(paths, cache, lto))
            {
                phase("pe-archive-reuse");
                return Ok(selected);
            }
            let selected = bald_pe_extract_traverse::extract(bald_pe_extract_traverse::Input {
                paths,
                entry,
                exports,
                objects,
                cache,
                lto,
                phase,
            })?;
            if let Some(plan) = retained {
                plan.record(paths, cache, lto, (&selected.0, &selected.1));
            }
            Ok(selected)
        }
    }
}
