use anyhow::{Context, Result};
use bald_args_elf::LinkArgs;
use bald_output_debug_split as debug_split;
use bald_output_gdb_index as gdb_index;

fn build_gdb_index(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    image: &[u8],
) -> Result<Option<Vec<u8>>> {
    let section =
        |name: &[u8]| -> Result<&[u8]> { Ok(debug_split::section(image, name)?.unwrap_or(&[])) };
    let sections = gdb_index::DebugSections {
        info: section(b".debug_info")?,
        abbrev: section(b".debug_abbrev")?,
        ranges: section(b".debug_ranges")?,
        rnglists: section(b".debug_rnglists")?,
        addr: section(b".debug_addr")?,
        types: section(b".debug_types")?,
        pubnames: section(b".debug_gnu_pubnames")?,
        pubtypes: section(b".debug_gnu_pubtypes")?,
    };
    if sections.info.is_empty() {
        diagnostics.warn(format_args!(
            "--gdb-index: no .debug_info in the output, so no index was built"
        ));
        return Ok(None);
    }
    if sections.pubnames.is_empty() && sections.pubtypes.is_empty() {
        diagnostics.warn(format_args!(
            "--gdb-index: the inputs have no .debug_gnu_pubnames \
             (compile with -ggnu-pubnames); the index has no symbol table"
        ));
    }
    gdb_index::build(&sections)
}

/// Apply debug transformations which need the completed output image.
pub fn post_process_debug(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    args: &LinkArgs<'_, '_>,
    output_transaction: &bald_output_io::OutputTransaction,
) -> Result<()> {
    let output = &args.common.output;
    let mut image = std::fs::read(output)
        .with_context(|| format!("cannot re-read {} to post-process it", output.display()))?;
    let mut rewritten = false;
    if args.gdb_index
        && let Some(index) = build_gdb_index(diagnostics, &image)?
    {
        image = debug_split::add_section(
            &image,
            &[
                b".debug_gnu_pubnames",
                b".debug_gnu_pubtypes",
                b".gdb_index",
            ],
            b".gdb_index",
            &index,
        )?;
        rewritten = true;
    }
    match &args.separate_debug_file {
        Some(debug) => {
            let name = debug
                .file_name()
                .map(|n| n.as_encoded_bytes().to_vec())
                .unwrap_or_default();
            let (debug_bytes, program) = debug_split::split(&image, &name)?;
            bald_output_io::write_artifact(debug, &debug_bytes, output_transaction)
                .with_context(|| format!("cannot write {}", debug.display()))?;
            std::fs::write(output, &program)
                .with_context(|| format!("cannot rewrite {}", output.display()))?;
        }
        None if rewritten => {
            std::fs::write(output, &image)
                .with_context(|| format!("cannot rewrite {}", output.display()))?;
        }
        None => {}
    }
    Ok(())
}
