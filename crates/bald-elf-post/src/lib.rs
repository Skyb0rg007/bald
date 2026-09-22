use anyhow::{Context, Result};
use bald_output_debug_split as debug_split;
use bald_output_gdb_index as gdb_index;
use bald_output_gdb_inputs::InputPubs;
use std::io::{Seek, SeekFrom, Write};

fn build_gdb_index(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    image: &[u8],
    input_pubs: Option<&InputPubs<'_>>,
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
    let no_pubs = match input_pubs {
        Some(input) => input.is_empty(),
        None => sections.pubnames.is_empty() && sections.pubtypes.is_empty(),
    };
    if no_pubs {
        diagnostics.warn(format_args!(
            "--gdb-index: the inputs have no .debug_gnu_pubnames \
             (compile with -ggnu-pubnames); the index has no symbol table"
        ));
    }
    gdb_index::build(&sections, input_pubs)
}

/// The end of an ELF64 image whose section-header table is its last part.
fn elf64_end(image: &[u8]) -> Result<u64> {
    let word = |at: usize, width: usize| -> Result<u64> {
        let bytes = image.get(at..at + width).context("truncated ELF header")?;
        let mut raw = [0u8; 8];
        raw[..width].copy_from_slice(bytes);
        Ok(u64::from_le_bytes(raw))
    };
    let (shoff, entsize, mut count) = (word(40, 8)?, word(58, 2)?, word(60, 2)?);
    if count == 0 && shoff != 0 {
        // Extended numbering keeps the count in section 0's sh_size.
        count = word(usize::try_from(shoff)? + 32, 8)?;
    }
    count
        .checked_mul(entsize)
        .and_then(|size| shoff.checked_add(size))
        .context("ELF section-header table overflows u64")
}

/// Add `.gdb_index` without reading and rewriting the whole output. Only the
/// DWARF pages touched by the builder are faulted through the mapping; the
/// resulting non-allocated section replaces the old ELF metadata tail.
fn add_gdb_index_in_place(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output: &std::path::Path,
    input_pubs: Option<&InputPubs<'_>>,
) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(output)
        .with_context(|| format!("cannot open {} to add .gdb_index", output.display()))?;
    // SAFETY: this read-only mapping is kept immutable and dropped before the
    // file is changed. The linker owns the output, so no other writer can
    // concurrently resize it.
    let image = unsafe { memmap2::MmapOptions::new().map(&file) }
        .with_context(|| format!("cannot map {} to build .gdb_index", output.display()))?;
    let Some(index) = build_gdb_index(diagnostics, &image, input_pubs)? else {
        // The writer may have kept a longer reused file for this step.
        let end = elf64_end(&image)?;
        drop(image);
        if file.metadata()?.len() > end {
            file.set_len(end)
                .with_context(|| format!("cannot resize {}", output.display()))?;
        }
        return Ok(());
    };
    let tail = debug_split::add_section_tail(
        &image,
        &[
            b".debug_gnu_pubnames",
            b".debug_gnu_pubtypes",
            b".gdb_index",
        ],
        b".gdb_index",
        index.len(),
    )?;
    drop(image);

    let tail_len = tail.head.len() + tail.body_len + tail.rest.len();
    let length = tail
        .at
        .checked_add(u64::try_from(tail_len).context("rewritten ELF tail size exceeds u64")?)
        .context("rewritten ELF size overflows u64")?;
    file.set_len(length)
        .with_context(|| format!("cannot resize {} after .gdb_index", output.display()))?;
    // Map just the new tail and copy the index from a few threads: one
    // buffered write serializes the whole copy, while many writers only
    // contend on the file's page-cache lock.
    let page = 4096u64;
    let map_start = tail.at / page * page;
    let skip = usize::try_from(tail.at - map_start).context("ELF tail offset exceeds usize")?;
    // SAFETY: the linker owns the output; the range lies within the file
    // just resized and no other mapping of it is live.
    let mut map = unsafe {
        memmap2::MmapOptions::new()
            .offset(map_start)
            .len(skip + tail_len)
            .map_mut(&file)
    }
    .with_context(|| format!("cannot map {} to write .gdb_index", output.display()))?;
    let (head, rest) = map[skip..].split_at_mut(tail.head.len());
    head.copy_from_slice(&tail.head);
    let (body, trailer) = rest.split_at_mut(tail.body_len);
    trailer.copy_from_slice(&tail.rest);
    const WRITERS: usize = 8;
    let chunk = index.len().div_ceil(WRITERS).max(1 << 20);
    std::thread::scope(|scope| {
        for (out, bytes) in body.chunks_mut(chunk).zip(index.chunks(chunk)) {
            scope.spawn(move || out.copy_from_slice(bytes));
        }
    });
    drop(map);
    for (offset, bytes) in [
        (40, tail.section_headers.to_le_bytes().to_vec()),
        (60, tail.section_count.to_le_bytes().to_vec()),
        (62, tail.section_names.to_le_bytes().to_vec()),
    ] {
        file.seek(SeekFrom::Start(offset))
            .context("cannot seek to an ELF header field")?;
        file.write_all(&bytes)
            .with_context(|| format!("cannot update the ELF header in {}", output.display()))?;
    }
    Ok(())
}

/// Apply debug transformations which need the completed output image.
pub fn post_process_debug(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    output: &std::path::Path,
    add_gdb_index: bool,
    separate_debug_file: Option<&std::path::Path>,
    output_transaction: &bald_output_io::OutputTransaction,
    input_pubs: Option<&InputPubs<'_>>,
) -> Result<()> {
    if add_gdb_index && separate_debug_file.is_none() {
        return add_gdb_index_in_place(diagnostics, output, input_pubs);
    }
    let mut image = std::fs::read(output)
        .with_context(|| format!("cannot re-read {} to post-process it", output.display()))?;
    let mut rewritten = false;
    if add_gdb_index && let Some(index) = build_gdb_index(diagnostics, &image, None)? {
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
    match separate_debug_file {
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
