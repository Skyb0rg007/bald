pub mod cmse;
pub(crate) mod implib;

use anyhow::{Context, Result};
use bald_args_diagnostics::Diagnostics;
use bald_binary_read::endian::Endian;
use bald_elf_section_table::format::Format;
use bald_elf_types::SHF_COMPRESSED;
use bald_error::implementation::{
    anyhow_context_message as context_error, io_context as io_lit, io_context_message as io_msg,
};
use bald_input_storage::LinkStorage;
use bald_output_debug_split as debug_split;
use bald_output_gdb_inputs::InputPubs;
use bald_output_gdb_units::DebugSections;
use bald_output_patch::RetainedBuildId;
use std::borrow::Cow;
use std::io::{Seek, SeekFrom, Write};

/// The sections `.gdb_index` supersedes in the output.
const GDB_INDEX_REPLACES: &[&[u8]] = &[b".debug_gnu_pubnames", b".debug_gnu_pubtypes", b".gdb_index"];

/// The DWARF sections the index reads, in `DebugSections` field order.
const INDEX_SOURCES: [&[u8]; 8] = [
    b".debug_info",
    b".debug_abbrev",
    b".debug_ranges",
    b".debug_rnglists",
    b".debug_addr",
    b".debug_types",
    b".debug_gnu_pubnames",
    b".debug_gnu_pubtypes",
];

/// The index's source sections as the output holds them, inflated where
/// `--compress-debug-sections` compressed them: the builder parses DWARF,
/// not an ELF compression header and its stream.
fn index_sources(image: &[u8]) -> Result<[Cow<'_, [u8]>; 8]> {
    let mut sources: [Cow<'_, [u8]>; 8] = Default::default();
    for (source, name) in sources.iter_mut().zip(INDEX_SOURCES) {
        if let Some(section) = debug_section(image, name)? {
            *source = section;
        }
    }
    Ok(sources)
}

fn debug_section<'a>(image: &'a [u8], name: &[u8]) -> Result<Option<Cow<'a, [u8]>>> {
    let Some((bytes, flags)) = debug_split::section(image, name)? else {
        return Ok(None);
    };
    if flags & SHF_COMPRESSED == 0 {
        return Ok(Some(Cow::Borrowed(bytes)));
    }
    let format = Format::parse(image)?;
    let header_size = if format.is64 { 24 } else { 12 };
    let ch_type = format.endian.read32(bytes, 0).context("truncated compression header")?;
    let size = format.word(bytes, if format.is64 { 8 } else { 4 }).context("truncated compression header")?;
    let payload = bytes.get(header_size..).context("truncated compression header")?;
    Ok(Some(Cow::Owned(
        bald_input_decompress::inflate(ch_type, size, payload)
            .map_err(|e| context_error(e, format!("cannot inflate {}", name.escape_ascii())))?,
    )))
}

mod names;
mod rust;

/// Whether completed-image debug transformations were requested.
pub fn requested(args: &bald_args_elf::ElfArgs) -> bool {
    (!args.layout.no_section_headers
        && args.optimization.oformat.is_none()
        && (args.diagnostics.gdb_index || args.diagnostics.debug_names))
        || args.diagnostics.separate_debug_file.is_some()
}

fn build_gdb_index<'a>(
    diagnostics: &Diagnostics,
    (sources, zero_is_mapped, endian): (&'a [Cow<'a, [u8]>; 8], bool, Endian),
    input_pubs: Option<&InputPubs<'a>>,
    size_hint: &(dyn Fn(usize) + Sync),
    reuse: Option<(std::sync::Arc<bald_relink_reuse::Session>, bool)>,
    (image, storage, lld): (&[u8], &'a LinkStorage, bool),
    tombstones: [Option<u64>; 4],
) -> Result<Option<bald_output_gdb_reuse::Payload<'a>>> {
    let [info, abbrev, ranges, rnglists, addr, types, pubnames, pubtypes] = sources;
    let sections = DebugSections {
        endian,
        info,
        abbrev,
        ranges,
        rnglists,
        addr,
        types,
        pubnames,
        pubtypes,
        zero_is_mapped,
        range_tombstone: tombstones[0],
        address_tombstones: [tombstones[1], tombstones[2], tombstones[3]],
    };
    if sections.info.is_empty() {
        if !lld {
            diagnostics.warn(format_args!("--gdb-index: no .debug_info in the output, so no index was built"));
        }
        return Ok(None);
    }
    let no_pubs = match input_pubs {
        Some(input) => input.is_empty(),
        None => sections.pubnames.is_empty() && sections.pubtypes.is_empty(),
    };
    let missing = bald_output_gdb_index::coverage::missing(&sections, input_pubs)?;
    let mut declined = String::new();
    if !missing.is_empty() {
        match rust::supplement(&sections, &missing, image, input_pubs, size_hint, storage)? {
            rust::Supplement::Complete(index) => {
                return Ok(Some(bald_output_gdb_reuse::Payload::Fresh(*index)));
            }
            rust::Supplement::Declined(reason) => declined = format!("; name discovery declined: {reason}"),
        }
    }
    if no_pubs && !lld {
        diagnostics.warn(format_args!(
            "--gdb-index: the inputs have no .debug_gnu_pubnames \
             (compile with -ggnu-pubnames); the index has no symbol table{declined}"
        ));
    } else if !no_pubs && !missing.is_empty() {
        diagnostics.warn(format_args!(
            "--gdb-index: some compilation units lack GNU pubnames/pubtypes \
             (compile all sources with -ggnu-pubnames); omitting the incomplete \
             index so GDB can read the full DWARF{declined}"
        ));
        return Ok(None);
    }
    bald_output_gdb_reuse::prepare(&sections, input_pubs, size_hint, reuse)
}

/// The end of an ELF image whose section-header table is its last part.
fn elf_end(image: &[u8]) -> Result<u64> {
    let format = Format::parse(image)?;
    let shoff = format.word(image, format.shoff_at()).context("truncated ELF header")?;
    let entsize = u64::from(format.endian.read16(image, format.shnum_at() - 2).context("truncated ELF header")?);
    let mut count = u64::from(format.endian.read16(image, format.shnum_at()).context("truncated ELF header")?);
    if count == 0 && shoff != 0 {
        let at =
            usize::try_from(shoff)?.checked_add(format.sh_size_at()).context("ELF section offset overflows usize")?;
        count = format.word(image, at).context("truncated ELF section header")?;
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
    reuse: Option<(std::sync::Arc<bald_relink_reuse::Session>, bool)>,
    (storage, lld): (&LinkStorage, bool),
    tombstones: [Option<u64>; 4],
) -> Result<()> {
    let mut file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(output)
        .map_err(|error| io_msg(error, format!("cannot open {} to add .gdb_index", output.display())))?;
    // SAFETY: this read-only mapping is never written through, and the index
    // is written only past every section body it reads (see
    // `add_section_tail`). The linker owns the output, so no other writer can
    // concurrently resize it.
    let image = unsafe { memmap2::MmapOptions::new().map(&file) }
        .map_err(|error| io_msg(error, format!("cannot map {} to build .gdb_index", output.display())))?;
    let format = Format::parse(&image)?;
    let prepared = prepare_index_pages(&file, &image, input_pubs)?;
    // Extend the prepared range as the builder learns how large the index
    // is, never past it: pages beyond the final size would be truncated.
    let prepared_limit = std::sync::atomic::AtomicUsize::new(prepared.as_ref().map_or(0, |prepared| prepared.3));
    let size_hint = |index_bytes: usize| {
        if let Some((control, at, start, _, _)) = &prepared {
            let end = at.saturating_add(index_bytes as u64).saturating_sub(*start);
            let end = usize::try_from(end).unwrap_or(usize::MAX);
            let limit = prepared_limit.fetch_max(end, std::sync::atomic::Ordering::AcqRel);
            if end > limit {
                control.settle_at(end);
                control.grow_to(|| end);
            }
        }
    };
    let sources = index_sources(&image)?;
    let mapped = debug_split::maps_address(&image, 0)?;
    let built = build_gdb_index(
        diagnostics,
        (&sources, mapped, format.endian),
        input_pubs,
        &size_hint,
        reuse,
        (&image, storage, lld),
        tombstones,
    );
    // The prepared pages stay in the page cache; the index is written to
    // them through the tail mapping below.
    let prepared = prepared.and_then(|(control, _, start, _, preparing)| {
        control.stop();
        preparing.join().ok().map(|(_, map)| (start, map))
    });
    let Some(index) = built? else {
        // The writer may have kept a longer reused file for this step.
        let end = elf_end(&image)?;
        drop(image);
        if file.metadata()?.len() > end {
            file.set_len(end).map_err(|error| io_msg(error, format!("cannot resize {}", output.display())))?;
        }
        return Ok(());
    };
    let tail = debug_split::add_section_tail(&image, GDB_INDEX_REPLACES, b".gdb_index", index.len())?;

    let tail_len = tail.head.len() + tail.body_len + tail.rest.len();
    let length = tail
        .at
        .checked_add(u64::try_from(tail_len).context("rewritten ELF tail size exceeds u64")?)
        .context("rewritten ELF size overflows u64")?;
    file.set_len(length)
        .map_err(|error| io_msg(error, format!("cannot resize {} after .gdb_index", output.display())))?;
    // Map just the new tail and serialize the index straight into it: a
    // separate buffer cost Chrome debug 415 MB of zeroed pages and a 68 ms
    // copy.
    let page = 4096u64;
    // The prepared mapping already holds the index's pages; a fresh one
    // would fault each of them again.
    let (map_start, mut map) = match prepared {
        Some((start, map))
            if start <= tail.at
                && usize::try_from(tail.at - start).is_ok_and(|skip| skip.saturating_add(tail_len) <= map.len()) =>
        {
            (start, map)
        }
        _ => {
            let map_start = tail.at / page * page;
            let len = usize::try_from(tail.at - map_start).context("ELF tail offset exceeds usize")? + tail_len;
            // SAFETY: the linker owns the output and the range lies within the file
            // just resized. The read-only image overlaps it only in the old ELF
            // metadata the index does not reference.
            let map = unsafe { memmap2::MmapOptions::new().offset(map_start).len(len).map_mut(&file) }
                .map_err(|error| io_msg(error, format!("cannot map {} to write .gdb_index", output.display())))?;
            (map_start, map)
        }
    };
    let skip = usize::try_from(tail.at - map_start).context("ELF tail offset exceeds usize")?;
    let (head, rest) = map[skip..skip + tail_len].split_at_mut(tail.head.len());
    head.copy_from_slice(&tail.head);
    let (body, trailer) = rest.split_at_mut(tail.body_len);
    trailer.copy_from_slice(&tail.rest);
    index.write(body);
    // Unmapping re-marks every written page dirty under the file's lock:
    // let it run beside the header updates and rehash, then wait for it
    // (a writable mapping keeps the output from executing).
    let unmapping = bald_output_unmap::discard_in_background(map);
    drop(image);
    for (offset, bytes) in format.header_updates(tail.section_headers, tail.section_count, tail.section_names)? {
        file.seek(SeekFrom::Start(offset)).map_err(|error| io_lit(error, "cannot seek to an ELF header field"))?;
        file.write_all(&bytes)
            .map_err(|error| io_msg(error, format!("cannot update the ELF header in {}", output.display())))?;
    }
    if let Some(build_id) = build_id {
        let descriptor = build_id.descriptor as u64;
        // SAFETY: as above; every write to the file is finished.
        let image = unsafe { memmap2::MmapOptions::new().map(&file) }
            .map_err(|error| io_msg(error, format!("cannot map {} to rehash it", output.display())))?;
        let at = usize::try_from(tail.at).context("ELF tail offset exceeds usize")?;
        let digest = build_id.redigest(&image, at);
        drop(image);
        file.seek(SeekFrom::Start(descriptor)).map_err(|error| io_lit(error, "cannot seek to the build ID"))?;
        file.write_all(&digest)
            .map_err(|error| io_msg(error, format!("cannot update the build ID in {}", output.display())))?;
    }
    unmapping.join();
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
    let pubs_bytes: usize = pubs.names.iter().chain(&pubs.types).map(|unit| unit.bytes.len()).sum();
    let estimate = pubs_bytes as u64 / 10;
    if estimate < MIN_PREPARED {
        return Ok(None);
    }
    // With an empty body this only locates the tail: the index starts there.
    let at = debug_split::add_section_tail(image, GDB_INDEX_REPLACES, b".gdb_index", 0)?.at;
    // From the tail's own page: MADV_POPULATE_WRITE keeps the bytes before
    // it, and the index is then written through this mapping.
    let start = at / PAGE * PAGE;
    let end = at.saturating_add(estimate);
    if end <= start {
        return Ok(None);
    }
    if file.metadata()?.len() < end {
        file.set_len(end)?;
    }
    let len = usize::try_from(end - start).context(".gdb_index estimate exceeds usize")?;
    // The builder's size hints grow the range later, up to the input
    // pubnames' size: indexes measured 13-27% of it.
    let room = len.max(pubs_bytes);
    // SAFETY: the linker owns the output and has just sized it to cover
    // `len` bytes of this range; the workers never touch pages past the
    // file's end, and MADV_POPULATE_WRITE leaves the bytes the builder reads
    // intact.
    let map = unsafe { memmap2::MmapOptions::new().offset(start).len(room).map_mut(file) }?;
    // A reused output can already back more than the estimate; growth only
    // ever lengthens the file past that.
    let backed = usize::try_from(file.metadata()?.len().saturating_sub(start))
        .context("output size exceeds usize")?
        .clamp(len, room);
    let control =
        std::sync::Arc::new(bald_output_populate::Control::growable_at(start, len, backed, file.try_clone()?));
    let preparing = bald_output_populate::start(file.try_clone()?, map, control.clone(), 8, true);
    Ok(Some((control, at, start, len, preparing)))
}

/// The preparation, the index tail's offset, the prepared range's start and
/// its initial length.
type IndexPages = (
    std::sync::Arc<bald_output_populate::Control>,
    u64,
    u64,
    usize,
    std::thread::JoinHandle<(std::fs::File, memmap2::MmapMut)>,
);

/// Apply debug transformations which need the completed output image.
pub fn post_process_debug(
    diagnostics: &Diagnostics,
    output: &std::path::Path,
    args: &bald_args_elf::ElfArgs,
    output_transaction: &bald_output_io::OutputTransaction,
    input_pubs: Option<&InputPubs<'_>>,
    build_id: Option<RetainedBuildId>,
    (cache, stats, storage): (bald_input_cache_state::CacheRead<'_>, bool, &LinkStorage),
) -> Result<()> {
    let reuse = bald_relink_reuse::Session::open_derived(cache, "elf-debug-index").map(|session| (session, stats));
    let tombstones = [b".debug_ranges".as_slice(), b".debug_info", b".debug_addr", b".debug_rnglists"].map(|name| {
        args.linking
            .z_flags
            .dead_reloc
            .iter()
            .rev()
            .find(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, name))
            .map(|(_, value)| *value)
    });
    let add_gdb_index = args.diagnostics.gdb_index;
    let separate_debug_file = args.diagnostics.separate_debug_file.as_deref();
    // The output is still at its working file until the link publishes it.
    let output = &*output_transaction.resolve(output);
    if add_gdb_index && !args.diagnostics.debug_names && separate_debug_file.is_none() {
        return add_gdb_index_in_place(
            diagnostics,
            output,
            input_pubs,
            build_id,
            reuse,
            (storage, args.linking.ld_lld),
            tombstones,
        );
    }
    let mut image = std::fs::read(output)
        .map_err(|error| io_msg(error, format!("cannot re-read {} to post-process it", output.display())))?;
    let mut rewritten = false;
    if args.diagnostics.debug_names
        && let Some(merged) = names::merge(&image, args, (cache, stats))?
    {
        image = merged;
        rewritten = true;
    }
    if add_gdb_index
        && let Some(index) = build_gdb_index(
            diagnostics,
            (&index_sources(&image)?, debug_split::maps_address(&image, 0)?, Format::parse(&image)?.endian),
            input_pubs,
            &|_| {},
            reuse,
            (&image, storage, args.linking.ld_lld),
            tombstones,
        )?
        .map(bald_output_gdb_reuse::Payload::into_vec)
    {
        image = debug_split::add_section(&image, GDB_INDEX_REPLACES, b".gdb_index", &index)?;
        rewritten = true;
    }
    if rewritten && let Some(build_id) = build_id {
        let start = build_id.descriptor;
        let digest = build_id.redigest(&image, 0);
        image[start..start + digest.len()].copy_from_slice(&digest);
    }
    match separate_debug_file {
        Some(debug) => {
            let name = debug.file_name().map(|n| n.as_encoded_bytes().to_vec()).unwrap_or_default();
            let (debug_bytes, program) = debug_split::split(&image, &name)?;
            bald_output_io::write_artifact(debug, &debug_bytes, output_transaction)
                .map_err(|e| context_error(e, format!("cannot write {}", debug.display())))?;
            std::fs::write(output, &program)
                .map_err(|error| io_msg(error, format!("cannot rewrite {}", output.display())))?;
        }
        None if rewritten => {
            std::fs::write(output, &image)
                .map_err(|error| io_msg(error, format!("cannot rewrite {}", output.display())))?;
        }
        None => {
            // The writer may retain the previous output's longer tail for an
            // index pass. Even when neither index is produced, finish sizing it.
            let end = elf_end(&image)?;
            if image.len() as u64 > end {
                std::fs::OpenOptions::new()
                    .write(true)
                    .open(output)?
                    .set_len(end)
                    .map_err(|error| io_msg(error, format!("cannot resize {}", output.display())))?;
            }
        }
    }
    Ok(())
}
