use anyhow::{Context, Result};
use bald_args_diagnostics::Diagnostics;
use bald_output_debug_split as debug_split;
use bald_output_gdb_index as gdb_index;
use bald_output_gdb_inputs::InputPubs;
use bald_output_patch::RetainedBuildId;
use std::io::{Seek, SeekFrom, Write};

/// The sections `.gdb_index` supersedes in the output.
const GDB_INDEX_REPLACES: &[&[u8]] = &[
    b".debug_gnu_pubnames",
    b".debug_gnu_pubtypes",
    b".gdb_index",
];

fn build_gdb_index(
    diagnostics: &Diagnostics,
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
    diagnostics: &Diagnostics,
    output: &std::path::Path,
    input_pubs: Option<&InputPubs<'_>>,
    build_id: Option<RetainedBuildId>,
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
    let prepared = prepare_index_pages(&file, &image, input_pubs)?;
    let built = build_gdb_index(diagnostics, &image, input_pubs);
    // The prepared pages are already mapped here: the index's start is copied
    // through this mapping rather than faulted in again through a new one.
    let prepared = prepared.and_then(|(control, start, preparing)| {
        control.stop();
        preparing.join().ok().map(|(_, map)| (start, map))
    });
    let Some(index) = built? else {
        // The writer may have kept a longer reused file for this step.
        let end = elf64_end(&image)?;
        drop(image);
        if file.metadata()?.len() > end {
            file.set_len(end)
                .with_context(|| format!("cannot resize {}", output.display()))?;
        }
        return Ok(());
    };
    let tail =
        debug_split::add_section_tail(&image, GDB_INDEX_REPLACES, b".gdb_index", index.len())?;
    drop(image);

    let tail_len = tail.head.len() + tail.body_len + tail.rest.len();
    let length = tail
        .at
        .checked_add(u64::try_from(tail_len).context("rewritten ELF tail size exceeds u64")?)
        .context("rewritten ELF size overflows u64")?;
    file.set_len(length)
        .with_context(|| format!("cannot resize {} after .gdb_index", output.display()))?;
    // Map just the new tail and copy the index into it.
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
    let body_at = tail.at + tail.head.len() as u64;
    match prepared {
        Some((start, mut prepared)) if start >= body_at && start < body_at + index.len() as u64 => {
            let lo = usize::try_from(start - body_at).context(".gdb_index offset exceeds usize")?;
            let hi = (lo + prepared.len()).min(index.len());
            copy_parallel(&mut prepared[..hi - lo], &index[lo..hi]);
            copy_parallel(&mut body[..lo], &index[..lo]);
            copy_parallel(&mut body[hi..], &index[hi..]);
        }
        _ => copy_parallel(body, &index),
    }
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
    if let Some(build_id) = build_id {
        let (descriptor, len) = (build_id.descriptor as u64, build_id.len);
        // SAFETY: as above; every write to the file is finished.
        let image = unsafe { memmap2::MmapOptions::new().map(&file) }
            .with_context(|| format!("cannot map {} to rehash it", output.display()))?;
        let at = usize::try_from(tail.at).context("ELF tail offset exceeds usize")?;
        let digest = build_id.redigest(&image, at);
        drop(image);
        file.seek(SeekFrom::Start(descriptor))
            .context("cannot seek to the build ID")?;
        file.write_all(&digest[..len])
            .with_context(|| format!("cannot update the build ID in {}", output.display()))?;
    }
    Ok(())
}

/// Fault in the start of `.gdb_index`'s pages while it is built. Copying the
/// index afterwards populated 435 MB of new page cache in Chrome's debug link
/// at the kernel's per-file rate, 160 ms after the 220 ms build. The index
/// is not sized until the build ends, so prepare a tenth of the input
/// pubnames: indexes measured 13-27% of them, and pages past the final size
/// would have to be truncated again.
fn prepare_index_pages(
    file: &std::fs::File,
    image: &[u8],
    input_pubs: Option<&InputPubs<'_>>,
) -> Result<Option<IndexPages>> {
    const MIN_PREPARED: u64 = 32 << 20;
    const PAGE: u64 = 4096;
    let Some(pubs) = input_pubs else {
        return Ok(None);
    };
    let pubs_bytes: usize = pubs
        .names
        .iter()
        .chain(&pubs.types)
        .map(|unit| unit.bytes.len())
        .sum();
    let estimate = pubs_bytes as u64 / 10;
    if estimate < MIN_PREPARED {
        return Ok(None);
    }
    // With an empty body this only locates the tail: the index starts there.
    let at = debug_split::add_section_tail(image, GDB_INDEX_REPLACES, b".gdb_index", 0)?.at;
    let start = at.div_ceil(PAGE) * PAGE;
    let end = at.saturating_add(estimate);
    if end <= start {
        return Ok(None);
    }
    if file.metadata()?.len() < end {
        file.set_len(end)?;
    }
    let len = usize::try_from(end - start).context(".gdb_index estimate exceeds usize")?;
    // SAFETY: the linker owns the output and has just sized it to cover this
    // range; MADV_POPULATE_WRITE leaves the bytes the builder reads intact.
    let map = unsafe {
        memmap2::MmapOptions::new()
            .offset(start)
            .len(len)
            .map_mut(file)
    }?;
    let control = std::sync::Arc::new(bald_output_populate::Control::new(usize::MAX));
    let prepared_at = start;
    let preparing = bald_output_populate::start(
        file.try_clone()?,
        map,
        control.clone(),
        8,
        PAGE as usize,
        true,
    );
    Ok(Some((control, prepared_at, preparing)))
}

type IndexPages = (
    std::sync::Arc<bald_output_populate::Control>,
    u64,
    std::thread::JoinHandle<(std::fs::File, memmap2::MmapMut)>,
);

/// Copy from a few threads: one buffered write serializes the whole copy,
/// while many writers only contend on the file's page-cache lock.
fn copy_parallel(out: &mut [u8], bytes: &[u8]) {
    const WRITERS: usize = 8;
    let chunk = bytes.len().div_ceil(WRITERS).max(1 << 20);
    std::thread::scope(|scope| {
        for (out, bytes) in out.chunks_mut(chunk).zip(bytes.chunks(chunk)) {
            scope.spawn(move || out.copy_from_slice(bytes));
        }
    });
}

/// Apply debug transformations which need the completed output image.
pub fn post_process_debug(
    diagnostics: &Diagnostics,
    output: &std::path::Path,
    add_gdb_index: bool,
    separate_debug_file: Option<&std::path::Path>,
    output_transaction: &bald_output_io::OutputTransaction,
    input_pubs: Option<&InputPubs<'_>>,
    build_id: Option<RetainedBuildId>,
) -> Result<()> {
    if add_gdb_index && separate_debug_file.is_none() {
        return add_gdb_index_in_place(diagnostics, output, input_pubs, build_id);
    }
    let mut image = std::fs::read(output)
        .with_context(|| format!("cannot re-read {} to post-process it", output.display()))?;
    let mut rewritten = false;
    if add_gdb_index && let Some(index) = build_gdb_index(diagnostics, &image, None)? {
        image = debug_split::add_section(&image, GDB_INDEX_REPLACES, b".gdb_index", &index)?;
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
