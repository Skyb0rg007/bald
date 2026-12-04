//! `--compress-debug-sections` and `--compress-sections`: each compressed
//! output section's bytes, assembled as the write would and compressed.
use anyhow::{Context, Result, bail};
use bald_address_domains::FileOffset;
use bald_elf_abi::Chdr;
use bald_elf_types::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_ALLOC, SHF_COMPRESSED};
use bald_error::InternalErrorExt as _;
use bald_input_cache_state as cache;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_output_apply::apply_relocations;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_output_build::{DebugBlob, JobLayout, build_jobs};
use bald_output_bytes::copy_bytes;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
#[derive(Clone, Copy)]
pub struct CompressionLayout<'a, 'link> {
    pub jobs: JobLayout<'a, 'link>,
    pub relocation: RelocationLayout<'a, 'link>,
    pub merge_inputs: &'a [InputSectionId],
}
/// Compress non-allocated output sections into ELF `SHF_COMPRESSED` blobs.
/// Runs after `compute` and before `write`; the caller commits the resulting
/// section geometry with [`apply_compressed_sections`].
///
/// Each candidate's fully relocated bytes are assembled as the write phase
/// would produce them (the same copy + `apply_relocations`, and the owned
/// fragments of a merged section), compressed, and kept only when smaller.
/// The sections are non-allocated, so this moves no address and no relocated
/// byte; only the file offsets of the non-allocated tail change. On any
/// assembly error a section is left raw: compression is an opt-in size
/// optimization, never a correctness dependency.
pub fn compress_sections<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: CompressionLayout<'_, 'link>,
    debug: bald_args_elf::DebugCompress,
    rules: &[(bald_symbol_pattern::Pattern, bald_args_elf::DebugCompress)],
    cache: (cache::CacheRecorder<'_>, bool, bool),
) -> Result<Vec<DebugBlob>> {
    let layout = CompressionLayout { relocation: layout.relocation.with_files(files), ..layout };
    let compression = bald_debug_compress::reuse::Cache::new(
        cache.0.read(),
        cache.1,
        bald_relink_reuse::ReuseStore::ElfCompression,
        cache.2,
    );
    // What to do with one output section: `--compress-debug-sections` speaks
    // for `.debug*`, and a later `--compress-sections` rule overrides it —
    // including with `none`, which is how a build compresses everything but
    // one section.
    let scheme_of = |name: &[u8]| {
        let mut scheme = if name.starts_with(b".debug") { debug } else { bald_args_elf::DebugCompress::None };
        for (pat, s) in rules {
            if pat.matches(name) {
                scheme = *s;
            }
        }
        scheme
    };
    if layout.relocation.lld && !rules.is_empty() {
        for section in layout.relocation.outsecs {
            if section.flags & SHF_ALLOC != 0
                && rules
                    .iter()
                    .rev()
                    .find(|(pattern, _)| pattern.matches(&section.name))
                    .is_some_and(|(_, scheme)| *scheme != bald_args_elf::DebugCompress::None)
            {
                bail!(
                    "--compress-sections: section '{}' with the SHF_ALLOC flag cannot be compressed",
                    String::from_utf8_lossy(&section.name)
                );
            }
        }
    }
    // Phase 1: assemble each candidate's relocated content and compress it,
    // sections in parallel and each section's shards in parallel inside
    // `bald_debug_compress`. Purely an immutable read of `layout`.
    let candidates: Vec<usize> = (layout.relocation.outsecs.iter().enumerate())
        .filter(|(_, osec)| {
            // Allocated sections are out: a loader reads them as they are,
            // and compressing one would be a section the program cannot use.
            osec.flags & SHF_ALLOC == 0
                && !osec.is_nobits()
                && scheme_of(&osec.name) != bald_args_elf::DebugCompress::None
        })
        .map(|(idx, _)| idx)
        .collect();
    let mut wanted = vec![false; layout.relocation.outsecs.len()];
    for &index in &candidates {
        wanted[index] = true;
    }
    let Ok((all_jobs, spans)) = build_jobs(
        storage,
        cache::CacheRecorder::disabled(),
        files,
        JobLayout { only: Some(&wanted), ..layout.jobs },
        false,
        false,
    ) else {
        return Ok(Vec::new());
    };
    // Index the spans by output section so each candidate can find its jobs.
    let mut span_of: Vec<(usize, usize)> = vec![(0, 0); layout.relocation.outsecs.len()];
    for &span in &spans {
        let range = span.range();
        span_of[span.output_section.index()] = (range.start, range.end);
    }
    // Output sections that receive SHF_MERGE fragments (`.debug_str`,
    // `.debug_line_str`, `.comment`): these have no copy jobs, so they need
    // the merge path below to assemble their bytes.
    let merge_targets: std::collections::HashSet<OutputSectionId> =
        layout.relocation.merge.iter().map(|fm| fm.outsec).collect();
    // Even a candidate left raw can become compressible after an edit.
    // Record its current contributors while the uncompressed jobs still exist.
    if cache.0.read().is_enabled() && !candidates.is_empty() {
        let mut opaque = vec![Vec::new(); files.len()];
        for &index in &candidates {
            let (start, end) = span_of[index];
            for job in &all_jobs[start..end] {
                opaque[job.section.file().index()].push(job.section.section());
            }
        }
        for (object, mut sections) in files.iter().zip(opaque) {
            if !sections.is_empty() {
                sections.sort_unstable();
                cache.0.record_opaque(object.cache_record, sections);
            }
        }
    }
    let blobs: Vec<Option<DebugBlob>> = candidates
        .par_iter()
        .map(|&idx| {
            let osec = &layout.relocation.outsecs[idx];
            let scheme = scheme_of(&osec.name);
            let ch_type =
                if scheme == bald_args_elf::DebugCompress::Zstd { ELFCOMPRESS_ZSTD } else { ELFCOMPRESS_ZLIB };
            let (job_start, job_end) = span_of[idx];
            let jobs = all_jobs.get(job_start..job_end)?;
            let output_section = OutputSectionId::from_usize_unchecked(idx);
            let is_merge = merge_targets.contains(&output_section);
            if jobs.is_empty() && !is_merge {
                return None; // no content
            }
            let scratch = assemble(files, resolution, layout, osec, output_section, jobs, is_merge)?;
            // Fixed shard boundaries and a fixed level keep the stream, and so
            // the whole link, byte-identical across runs and thread counts.
            let stream = if scheme == bald_args_elf::DebugCompress::Zstd {
                compression.zstd(&scratch)
            } else {
                compression.zlib(&scratch, bald_debug_compress::zlib_level(layout.relocation.lld))
            };
            let chdr = Chdr {
                ch_type,
                ch_reserved: 0,
                ch_size: osec.size,       // uncompressed length
                ch_addralign: osec.align, // ORIGINAL alignment
            };
            let arch = layout.relocation.arch;
            let mut blob = Vec::with_capacity(24 + stream.len());
            if arch.is_32bit() {
                // Elf32_Chdr: type, size and alignment words, no padding.
                for word in [ch_type, osec.size as u32, osec.align as u32] {
                    blob.extend_from_slice(&word.to_le_bytes());
                }
            } else {
                blob.extend_from_slice(bytemuck::bytes_of(&chdr));
            }
            if arch.big_endian() {
                let class = bald_elf_byteorder::Class::of(arch.is_32bit());
                bald_elf_byteorder::swap_records(&mut blob, class.chdr);
            }
            blob.extend_from_slice(&stream);
            // GNU ld's rule: keep it only if it shrank. A section that would
            // grow stays raw (no flag), so its normal copy jobs still run in
            // `write`.
            (u64::try_from(blob.len()).expect("buffer length fits u64") < osec.size)
                .then_some(DebugBlob { section: output_section, bytes: blob })
        })
        .collect();
    let blobs: Vec<DebugBlob> = blobs.into_iter().flatten().collect();
    Ok(blobs)
}
/// The bytes `write` would produce for `osec`: its copy jobs, relocated, and
/// for a merged section (`.debug_str`) each fragment's owning occurrence.
/// `None` when any piece cannot be assembled.
fn assemble<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: CompressionLayout<'_, 'link>,
    osec: &OutputSection,
    output_section: OutputSectionId,
    jobs: &[Job],
    is_merge: bool,
) -> Option<Vec<u8>> {
    let scratch_len = usize::try_from(osec.size).ok()?;
    let mut scratch = Vec::new();
    scratch.try_reserve_exact(scratch_len).ok()?;
    scratch.resize(scratch_len, 0);
    let output_offset = usize::try_from(osec.offset).ok()?;
    // Each job's place in `scratch`, all checked before any is written.
    let mut places = Vec::with_capacity(jobs.len());
    for job in jobs {
        let relative = job.output.start().checked_sub(output_offset)?;
        let end = relative.checked_add(job.output.len())?;
        (end <= scratch.len()).then_some(())?;
        places.push(relative..end);
    }
    let copy = |job: &Job, dst: &mut [u8]| -> Option<()> {
        let obj = files.get(job.section.file().index())?;
        let src = obj.section_bytes(job.section.section().index()).ok()?;
        let relaxed = layout.relocation.deletions.relaxed(job.section, src);
        if dst.len() != relaxed.len() {
            return None;
        }
        copy_bytes(dst, &relaxed);
        apply_relocations(job, dst, obj, resolution, &layout.relocation, src).ok()
    };
    // A large section's jobs, in order and apart, relocate on several workers.
    let apart = places.windows(2).all(|pair| pair[0].end <= pair[1].start);
    if apart && jobs.len() > 1 && scratch_len >= 256 << 10 {
        let output = bald_parallel_write::SharedMut::new(&mut scratch);
        jobs.par_iter().zip(places.par_iter()).with_max_len(1).try_for_each(|(job, place)| {
            // SAFETY: the places are in bounds and in increasing, disjoint order.
            copy(job, unsafe { output.range(place.clone()) })
        })?;
    } else {
        for (job, place) in jobs.iter().zip(places) {
            copy(job, scratch.get_mut(place)?)?;
        }
    }
    if !is_merge {
        return Some(scratch);
    }
    // Merge strings carry no relocations.
    if layout.merge_inputs.len() != layout.relocation.merge.len() {
        return None;
    }
    for (&section, fm) in layout.merge_inputs.iter().zip(layout.relocation.merge.iter()) {
        if fm.outsec != output_section || !fm.owns_fragments() {
            continue;
        }
        let object = files.get(section.file().index())?;
        let data = object.section_bytes(section.section().index()).ok()?;
        for f in fm.fragments().iter().filter(|f| f.owned) {
            let destination_start = usize::try_from(f.out_off).ok()?;
            let input_start = usize::try_from(f.in_off).ok()?;
            let len = usize::try_from(f.len).ok()?;
            let source = data.get(input_start..input_start.checked_add(len)?)?;
            scratch.get_mut(destination_start..destination_start.checked_add(len)?)?.copy_from_slice(source);
        }
    }
    Some(scratch)
}
pub fn apply_compressed_sections(
    blobs: &[DebugBlob],
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    file_data_end: &mut u64,
    alignment: u64,
) -> Result<()> {
    if blobs.is_empty() {
        return Ok(());
    }
    // Phase 2: rewrite the compressed sections' geometry.
    for blob in blobs {
        let osec = outsecs
            .get_mut(blob.section.index())
            .internal_context("internal error: compressed blob references missing output section")?;
        osec.flags |= SHF_COMPRESSED;
        osec.align = alignment;
        osec.size = u64::try_from(blob.bytes.len()).expect("buffer length fits u64");
    }
    // Phase 3: re-flow the non-alloc file-offset suffix, mirroring the layout
    // pass. The first non-alloc section's offset is unchanged (nothing before
    // it shrank), so anchor the cursor there and re-place the rest.
    let mut cursor: Option<u64> = None;
    for &i in order {
        let osec = &mut outsecs[i];
        if osec.flags & SHF_ALLOC != 0 {
            continue;
        }
        if osec.is_nobits() {
            if let Some(c) = cursor {
                osec.offset = FileOffset::new(c);
            }
            continue;
        }
        let c = cursor.unwrap_or(osec.offset.get());
        let align = osec.align.max(1);
        if !align.is_power_of_two() {
            return Err(bald_error::internal("internal error: output-section alignment is not a power of two"));
        }
        let o = bald_arithmetic::checked_align_up_pow2(c, align)
            .context("compressed output-section alignment overflows")?;
        osec.offset = FileOffset::new(o);
        cursor = Some(o.checked_add(osec.size).context("compressed output-section range overflows")?);
    }
    if let Some(c) = cursor {
        *file_data_end = c;
    }
    Ok(())
}
/// GNU aligns compressed sections for their ELF compression header; LLD uses one.
pub fn compressed_alignment(lld: bool, elf32: bool) -> u64 {
    if lld {
        1
    } else if elf32 {
        4
    } else {
        8
    }
}
