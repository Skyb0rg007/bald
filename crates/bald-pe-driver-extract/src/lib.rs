use anyhow::Result;
use bald_coff_archive as coff_archive;
use bald_pe_driver_lto::lto;
use bald_pe_extract_types::{ExportRoots, ExtractionCache, ParsedCoff};
pub mod auto_import;
pub mod import_wrap;
pub mod stdcall;
pub mod wrapping;

/// Parse eager COFF objects and lazily extract the live members of every
/// archive currently in the PE input list. Kept separate from `bald_pe_driver::link` so
/// `/DEFAULTLIB:` discovery can append another archive and either reuse the
/// ordered result or restart against the enlarged stable byte store.
#[expect(clippy::too_many_arguments, reason = "each round of default-library discovery passes the whole input set")]
pub fn extract_coff_inputs<'a>(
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
            exports.i386 |=
                objects.iter().any(|object| object.header.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386);
            // Proving a retained selection parsed and hashed every member of
            // every archive, while extraction parses only the members the
            // archive index selects: Rust's MinGW std link spent 118M
            // instructions on the proof against 65M on all of extraction.
            bald_pe_extract_traverse::extract(bald_pe_extract_traverse::Input {
                paths,
                datas,
                entry,
                exports,
                objects,
                cache,
                lto,
                phase,
            })
        }
    }
}
