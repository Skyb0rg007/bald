use anyhow::{Context, Result};
use bald_args_types as args;
use bald_output as output;

/// Apply debug transformations which need the completed output image.
pub fn post_process_debug(args: &args::Args) -> Result<()> {
    let output = &args.output;
    let mut image = std::fs::read(output)
        .with_context(|| format!("cannot re-read {} to post-process it", output.display()))?;
    let mut rewritten = false;
    if args.gdb_index {
        let section = |name: &[u8]| -> Result<&[u8]> {
            // SAFETY of the lifetime, not of memory: `image` is not mutated
            // until every borrow taken here is finished with.
            let bytes = output::debug_split::section(&image, name)?.unwrap_or(&[]);
            Ok(unsafe { std::slice::from_raw_parts(bytes.as_ptr(), bytes.len()) })
        };
        let sections = output::gdb_index::DebugSections {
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
            bald_args_diagnostics::warn(format_args!(
                "--gdb-index: no .debug_info in the output, so no index was built"
            ));
        } else {
            if sections.pubnames.is_empty() && sections.pubtypes.is_empty() {
                bald_args_diagnostics::warn(format_args!(
                    "--gdb-index: the inputs have no .debug_gnu_pubnames \
                     (compile with -ggnu-pubnames); the index has no symbol table"
                ));
            }
            if let Some(index) = output::gdb_index::build(&sections)? {
                image = output::debug_split::add_section(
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
        }
    }
    match &args.separate_debug_file {
        Some(debug) => {
            let name = debug
                .file_name()
                .map(|n| n.as_encoded_bytes().to_vec())
                .unwrap_or_default();
            let (debug_bytes, program) = output::debug_split::split(&image, &name)?;
            std::fs::write(debug, &debug_bytes)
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

pub fn report_mem(tag: &str) {
    if std::env::var_os("BALD_MEM").is_some() {
        let arena = bald_input_storage::ARENA_TOTAL.load(std::sync::atomic::Ordering::Relaxed);
        let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
        let get = |key: &str| {
            status
                .lines()
                .find(|line| line.starts_with(key))
                .unwrap_or("")
                .to_string()
        };
        eprintln!(
            "mem[{tag}]: arena={:.1}MB  {}  {}",
            arena as f64 / 1e6,
            get("RssAnon"),
            get("VmHWM")
        );
    }
}
