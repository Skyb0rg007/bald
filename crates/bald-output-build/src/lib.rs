//! Copy-job construction and debug-section compression.
pub mod symbol_metadata;
use anyhow::{Context, Result, bail};
use bald_address_domains::FileOffset;
use bald_elf_abi::Chdr;
use bald_elf_types::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_ALLOC, SHF_COMPRESSED, SHT_NOBITS};
use bald_error::InternalErrorExt as _;
use bald_error::implementation::integer_context as int_context;
use bald_input_cache_state as cache;
use bald_input_cache_types::{SectionCopyRecord, SectionDeletion};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;
use bald_output_apply::apply_relocations;
use bald_output_apply_types::{Job, JobSpan, OutputRange, RelocationLayout};
use bald_output_bytes::copy_bytes;
use bald_parallel_write::{UninitVec, assume_init_prefix};
use bald_resolve_types::Resolution;
use rayon::prelude::*;
/// zlib level for --compress-debug-sections. Fixed so the deflate output is
/// deterministic — the whole link stays byte-identical across runs.
const DEBUG_COMPRESS_LEVEL: u8 = 6;
/// Compressed contents and the output section that owns them.
pub struct DebugBlob {
    pub section: OutputSectionId,
    pub bytes: Vec<u8>,
}
const _: [(); std::mem::size_of::<(OutputSectionId, Vec<u8>)>()] =
    [(); std::mem::size_of::<DebugBlob>()];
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
    let layout = CompressionLayout {
        relocation: layout.relocation.with_files(files),
        ..layout
    };
    let compression =
        bald_debug_compress::reuse::Cache::new(cache.0.read(), cache.1, "elf-compression", cache.2);
    // What to do with one output section: `--compress-debug-sections` speaks
    // for `.debug*`, and a later `--compress-sections` rule overrides it —
    // including with `none`, which is how a build compresses everything but
    // one section.
    let scheme_of = |name: &[u8]| {
        let mut scheme = if name.starts_with(b".debug") {
            debug
        } else {
            bald_args_elf::DebugCompress::None
        };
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
    let Ok((all_jobs, spans)) = build_jobs(
        storage,
        cache::CacheRecorder::disabled(),
        files,
        layout.jobs,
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
            let ch_type = if scheme == bald_args_elf::DebugCompress::Zstd {
                ELFCOMPRESS_ZSTD
            } else {
                ELFCOMPRESS_ZLIB
            };
            let (job_start, job_end) = span_of[idx];
            let jobs = all_jobs.get(job_start..job_end)?;
            let output_section = OutputSectionId::from_usize_unchecked(idx);
            let is_merge = merge_targets.contains(&output_section);
            if jobs.is_empty() && !is_merge {
                return None; // no content
            }
            let scratch = assemble(
                files,
                resolution,
                layout,
                osec,
                output_section,
                jobs,
                is_merge,
            )?;
            // Fixed shard boundaries and a fixed level keep the stream, and so
            // the whole link, byte-identical across runs and thread counts.
            let stream = if scheme == bald_args_elf::DebugCompress::Zstd {
                compression.zstd(&scratch)
            } else {
                compression.zlib(&scratch, DEBUG_COMPRESS_LEVEL)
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
            (u64::try_from(blob.len()).expect("buffer length fits u64") < osec.size).then_some(
                DebugBlob {
                    section: output_section,
                    bytes: blob,
                },
            )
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
    for job in jobs {
        let relative = job.output.start().checked_sub(output_offset)?;
        let end = relative.checked_add(job.output.len())?;
        let obj = files.get(job.section.file().index())?;
        let src = obj.section_bytes(job.section.section().index()).ok()?;
        let relaxed = layout.relocation.deletions.relaxed(job.section, src);
        let dst = scratch.get_mut(relative..end)?;
        if dst.len() != relaxed.len() {
            return None;
        }
        copy_bytes(dst, &relaxed);
        apply_relocations(job, dst, obj, resolution, &layout.relocation, src).ok()?;
    }
    if !is_merge {
        return Some(scratch);
    }
    // Merge strings carry no relocations.
    if layout.merge_inputs.len() != layout.relocation.merge.len() {
        return None;
    }
    for (&section, fm) in layout
        .merge_inputs
        .iter()
        .zip(layout.relocation.merge.iter())
    {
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
            scratch
                .get_mut(destination_start..destination_start.checked_add(len)?)?
                .copy_from_slice(source);
        }
    }
    Some(scratch)
}
pub fn apply_compressed_sections(
    blobs: &[DebugBlob],
    outsecs: &mut [OutputSection],
    order: &[OutputSectionId],
    file_data_end: &mut u64,
) -> Result<()> {
    if blobs.is_empty() {
        return Ok(());
    }
    // Phase 2: rewrite the compressed sections' geometry.
    for blob in blobs {
        let osec = outsecs.get_mut(blob.section.index()).internal_context(
            "internal error: compressed blob references missing output section",
        )?;
        osec.flags |= SHF_COMPRESSED;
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
            return Err(bald_error::internal(
                "internal error: output-section alignment is not a power of two",
            ));
        }
        let o = bald_arithmetic::checked_align_up_pow2(c, align)
            .context("compressed output-section alignment overflows")?;
        osec.offset = FileOffset::new(o);
        cursor = Some(
            o.checked_add(osec.size)
                .context("compressed output-section range overflows")?,
        );
    }
    if let Some(c) = cursor {
        *file_data_end = c;
    }
    Ok(())
}
#[derive(Clone, Copy)]
pub struct JobLayout<'a, 'link> {
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub icf_folded: &'a bald_folded_sections::FoldedSections,
    pub deletions: &'a Deletions,
    /// `SectionLayout::linker_contents`: bytes the linker's own writers
    /// fill in sections that hold inputs too.
    pub linker_contents: &'a [(OutputSectionId, u64, u64)],
    /// A script's data commands and fills, which a reused output's code
    /// fill leaves alone as it does the linker's contents.
    pub script_writes: &'a [bald_layout_script_types::ScriptWrite],
}
impl<'a, 'link> JobLayout<'a, 'link> {
    pub fn of(layout: &'a bald_layout_types::Layout<'link>) -> Self {
        Self {
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            icf_folded: &layout.sections.icf_folded,
            deletions: &layout.relocations.deletions,
            linker_contents: &layout.sections.linker_contents,
            script_writes: &layout.script.script_writes,
        }
    }
}

/// Build the copy jobs, grouped by output section, ascending in file order
/// within each group — the flat list the write phase consumes, plus one
/// [`JobSpan`] per non-empty group in ascending output-offset order.
///
/// This is a counting sort in three stages. Stage 1 fans out over input
/// files: each file's kept sections become jobs in an arena slice, tagged
/// with their output section and counted per output section. Stage 2 turns
/// those per-file counts into exact destination slots (the prefix pass).
/// Stage 3 scatters every file's jobs straight into their final positions,
/// in parallel and with no intermediate per-section vectors to append.
pub fn build_jobs<'link>(
    storage: &'link LinkStorage,
    cache_session: cache::CacheRecorder<'_>,
    files: &[FileRef<'link>],
    layout: JobLayout<'_, 'link>,
    record: bool,
    in_place_cursors: bool,
) -> Result<(Vec<Job>, Vec<JobSpan>)> {
    let nsec = layout.outsecs.len();
    let starts_len = check_job_tables(files, layout)?;
    let record = record && cache_session.is_enabled();
    // With split DWARF/orphan sections the file-by-output matrix can require
    // hundreds of gigabytes while almost every entry is zero.
    if nsec > 256 && starts_len > 1 << 20 {
        let validated = validate_job_inputs(files, layout)?;
        return Ok(build_sparse_jobs(
            cache_session,
            files,
            layout,
            validated,
            record,
        ));
    }
    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct InlineU32(u32);

    impl InlineU32 {
        const RECOMPUTE: Self = Self(u32::MAX);

        #[inline]
        fn new(value: u64) -> Self {
            u32::try_from(value).map_or(Self::RECOMPUTE, Self)
        }

        #[inline]
        fn resolve(self, recompute: impl FnOnce() -> u64) -> u64 {
            if self.0 == Self::RECOMPUTE.0 {
                recompute()
            } else {
                u64::from(self.0)
            }
        }
    }

    #[derive(Clone, Copy)]
    struct StagedJob {
        shndx: SectionId,
        out_off: InlineU32,
        size: InlineU32,
        outsec: OutputSectionId,
    }
    const _: [(); 16] = [(); std::mem::size_of::<StagedJob>()];

    // Stage 1: per-file job lists (section order) + per-output-section counts.
    // Stage 1 also proves each job's ranges (`check_job`) on this same walk
    // instead of a separate pass over every section header.
    let per_file: Vec<(&[StagedJob], &[u32])> = files
        .par_iter()
        .enumerate()
        .map(|(file_idx, obj)| -> Result<_> {
            // Most input sections do not become copy jobs. Leave the backing
            // table uninitialized and write the compact prefix once instead
            // of filling a slot per section before overwriting it.
            let (out, counts) = storage.with_arena(|arena| {
                (
                    arena.slice_uninit::<StagedJob>(obj.sections.len()),
                    arena.slice_zeroed::<u32>(nsec),
                )
            });
            let mut n = 0usize;
            let mut file_jobs = Vec::new();
            let mut file_dels = Vec::new();
            for (shndx, shdr) in obj.sections.iter().enumerate() {
                let p = &layout.placements[file_idx][shndx];
                let Some(output_section) = p.out_sec.output_section() else {
                    continue;
                };
                if record && shdr.sh_size == 0 {
                    file_jobs.push(SectionCopyRecord::unwritten(shndx));
                }
                if shdr.sh_type == SHT_NOBITS
                    || shdr.sh_size == 0
                    // --icf: a folded placement aliases its representative's
                    // range; the representative's job writes the bytes.
                    || (!layout.icf_folded.is_empty()
                        && layout
                            .icf_folded
                            .contains(&InputSectionId::from_usize_unchecked(file_idx, shndx)))
                {
                    continue;
                }
                let osec = layout
                    .outsecs
                    .get(output_section.index())
                    .internal_context(
                        "internal error: copy-job placement references missing output section",
                    )?;
                if osec.is_nobits() || osec.ignores_input_contents() {
                    if record && osec.is_nobits() {
                        file_jobs.push(SectionCopyRecord::unwritten(shndx));
                    }
                    continue;
                }
                // A compressed .debug_* section's bytes come from its pre-built
                // blob (memcpy'd in content_side), not from per-input-section
                // copy jobs — skip them so nothing writes the uncompressed image.
                if osec.flags & SHF_COMPRESSED != 0 {
                    continue;
                }
                let section_id = InputSectionId::from_usize_unchecked(file_idx, shndx);
                check_job(obj, section_id, p, osec, layout.deletions)?;
                let out_off = osec.offset + p.offset;
                // riscv relaxation shrinks the copied span (0 elsewhere).
                let size = obj.section_geometry(shndx).0
                    - layout
                        .deletions
                        .total(InputSectionId::from_usize_unchecked(file_idx, shndx));
                out[n].write(StagedJob {
                    shndx: SectionId::from_usize_unchecked(shndx),
                    // The routed outputs are below 4 GiB. Preserve the
                    // general ELF case with a recompute sentinel instead of
                    // widening every one of a million ordinary records.
                    out_off: InlineU32::new(out_off.get()),
                    // Preserve support for enormous ELF sections without
                    // making every ordinary staged job carry eight-byte size.
                    // The sentinel is recomputed once during scatter.
                    size: InlineU32::new(size),
                    outsec: output_section,
                });
                counts[output_section.index()] += 1;
                n += 1;
                if record {
                    let section = SectionId::from_usize_unchecked(shndx);
                    file_jobs.push(SectionCopyRecord::new(section, out_off.get(), size));
                    let input = InputSectionId::from_usize_unchecked(file_idx, shndx);
                    file_dels.extend(
                        layout
                            .deletions
                            .ranges(input)
                            .iter()
                            .map(|&(start, len)| SectionDeletion::new(section, start, len)),
                    );
                }
            }
            if record && !file_jobs.is_empty() {
                cache::record_jobs(cache_session, obj.cache_record, file_jobs, file_dels);
            }
            if record && !layout.icf_folded.is_empty() {
                record_folded_comdats(cache_session, file_idx, obj, layout.icf_folded);
            }
            // SAFETY: slots 0..n were each initialized exactly once above;
            // slots n.. are never exposed.
            let out = unsafe { assume_init_prefix(out, n) };
            Ok((out, &counts[..]))
        })
        .collect::<Result<_>>()?;
    let validated = ValidatedJobInputs;
    // Stage 2: totals per output section, group order, and each file's start
    // slot within each group.
    // Chunks of files sum their counts in parallel; Chrome's matrix has
    // two million entries, which two serial walks took 3 ms to cover.
    let files_per_chunk = per_file
        .len()
        .div_ceil(rayon::current_num_threads() * 2)
        .max(256);
    let chunk_totals: Vec<Vec<u32>> = per_file
        .par_chunks(files_per_chunk)
        .map(|chunk| {
            let mut totals = vec![0u32; nsec];
            for (_, counts) in chunk {
                for (total, &c) in totals.iter_mut().zip(counts.iter()) {
                    *total += c;
                }
            }
            totals
        })
        .collect();
    let mut totals = vec![0u32; nsec];
    for chunk in &chunk_totals {
        for (total, &c) in totals.iter_mut().zip(chunk) {
            *total += c;
        }
    }
    let mut order: Vec<OutputSectionId> = (0..nsec)
        .filter(|&i| totals[i] > 0)
        .map(OutputSectionId::from_usize_unchecked)
        .collect();
    order.sort_unstable_by_key(|&section| layout.outsecs[section].offset);
    let mut spans: Vec<JobSpan> = Vec::with_capacity(order.len());
    // Per-outsec base slot; unreached sections keep 0 and are never scattered.
    let mut base = vec![0u32; nsec];
    let mut cursor = 0u32;
    for &section in &order {
        base[section.index()] = cursor;
        spans.push(JobSpan::new(section, cursor, totals[section.index()]));
        cursor += totals[section.index()];
    }
    let total_jobs = cursor as usize;
    // starts[file * nsec + outsec]: where this file's run for that section
    // begins. Files are walked in command-line order so the runs concatenate
    // in file order, matching the serial build.
    let mut starts = vec![0u32; starts_len];
    let chunk_bases: Vec<Vec<u32>> = chunk_totals
        .iter()
        .map(|chunk| {
            let start = base.clone();
            for (base, &c) in base.iter_mut().zip(chunk) {
                *base += c;
            }
            start
        })
        .collect();
    starts[..per_file.len() * nsec]
        .par_chunks_mut((files_per_chunk * nsec).max(1))
        .zip(per_file.par_chunks(files_per_chunk))
        .zip(chunk_bases)
        .for_each(|((rows, chunk), mut base)| {
            for (row, (_, counts)) in rows.chunks_mut(nsec.max(1)).zip(chunk) {
                for ((start, base), &c) in row.iter_mut().zip(base.iter_mut()).zip(counts.iter()) {
                    *start = *base;
                    *base += c;
                }
            }
        });
    // Stage 3: scatter into the flat list. Each file writes a disjoint set of
    // slots (the prefix sums make that so), and every slot in 0..total_jobs is
    // written exactly once, so the vector is fully initialized on return.
    let mut jobs = UninitVec::<Job>::new(total_jobs);
    let job_out = jobs.writer();
    let make_job = |file_index: usize, staged: StagedJob| -> Job {
        let output_section = &layout.outsecs[staged.outsec];
        let section_index = staged.shndx.index();
        let section = InputSectionId::new(
            bald_input_types::FileId::from_usize_unchecked(file_index),
            staged.shndx,
        );
        let output_offset = staged.out_off.resolve(|| {
            let placement = &layout.placements[file_index][section_index];
            (output_section.offset + placement.offset).get()
        });
        let size = staged.size.resolve(|| {
            files[file_index].section_geometry(section_index).0 - layout.deletions.total(section)
        });
        Job {
            section,
            output: validated.output_range(output_offset, size),
            addr: output_section.addr + (FileOffset::new(output_offset) - output_section.offset),
        }
    };
    let scatter = |f: usize, list: &[StagedJob], cur: &mut [u32]| {
        for &staged in list {
            let sec = staged.outsec;
            let slot = cur[sec.index()];
            cur[sec.index()] += 1;
            let job = make_job(f, staged);
            // SAFETY: `slot` is this file's next reserved slot for `sec`,
            // inside the section's span and inside the allocation.
            unsafe { job_out.write(slot as usize, job) };
        }
    };
    if in_place_cursors {
        let starts_view = bald_parallel_write::SharedMut::new(&mut starts);
        per_file.par_iter().enumerate().for_each(|(f, (list, _))| {
            // Reuse the prefix table as this file's mutable cursors rather
            // than allocate a copy of its row per object.
            // SAFETY: each file owns one distinct `nsec`-element row.
            let cur = unsafe { starts_view.range(f * nsec..(f + 1) * nsec) };
            scatter(f, list, cur);
        });
    } else {
        per_file.par_iter().enumerate().for_each(|(f, (list, _))| {
            scatter(f, list, &mut starts[f * nsec..(f + 1) * nsec].to_vec());
        });
    }
    // SAFETY: the section/file prefix sums partition every slot below
    // `total_jobs`, and each staged job advances exactly one cursor.
    let jobs = unsafe { jobs.assume_init() };
    Ok((jobs, spans))
}

/// Keep one record per real contribution when a dense prefix matrix is wasteful.
fn build_sparse_jobs(
    cache_session: cache::CacheRecorder<'_>,
    files: &[FileRef<'_>],
    layout: JobLayout<'_, '_>,
    validated: ValidatedJobInputs,
    record: bool,
) -> (Vec<Job>, Vec<JobSpan>) {
    let per_file: Vec<Vec<(OutputSectionId, Job)>> = files
        .par_iter()
        .enumerate()
        .map(|(fi, object)| {
            let mut jobs = Vec::new();
            let mut records = Vec::new();
            let mut deletions = Vec::new();
            for (si, section) in object.sections.iter().enumerate() {
                let placement = &layout.placements[fi][si];
                let Some(output_id) = placement.out_sec.output_section() else {
                    continue;
                };
                let output = &layout.outsecs[output_id];
                let input = InputSectionId::from_usize_unchecked(fi, si);
                if section.sh_type == SHT_NOBITS
                    || section.sh_size == 0
                    || output.is_nobits()
                    || output.ignores_input_contents()
                    || output.flags & SHF_COMPRESSED != 0
                    || layout.icf_folded.contains(&input)
                {
                    continue;
                }
                let offset = output.offset + placement.offset;
                let size = object.section_geometry(si).0 - layout.deletions.total(input);
                jobs.push((
                    output_id,
                    Job {
                        section: input,
                        output: validated.output_range(offset.get(), size),
                        addr: output.addr + placement.offset,
                    },
                ));
                if record {
                    let section = SectionId::from_usize_unchecked(si);
                    records.push(SectionCopyRecord::new(section, offset.get(), size));
                    deletions.extend(
                        layout
                            .deletions
                            .ranges(input)
                            .iter()
                            .map(|&(start, len)| SectionDeletion::new(section, start, len)),
                    );
                }
            }
            if record && !records.is_empty() {
                cache::record_jobs(cache_session, object.cache_record, records, deletions);
            }
            if record && !layout.icf_folded.is_empty() {
                record_folded_comdats(cache_session, fi, object, layout.icf_folded);
            }
            jobs
        })
        .collect();
    let count: usize = per_file.iter().map(Vec::len).sum();
    let mut grouped = Vec::with_capacity(count);
    for mut jobs in per_file {
        grouped.append(&mut jobs);
    }
    // Stable order inside a section is input-file order then input-section order,
    // exactly as in the dense prefix/scatter path.
    grouped.par_sort_unstable_by_key(|(output, job)| {
        (
            layout.outsecs[*output].offset,
            output.index(),
            job.section.file().index(),
            job.section.section().index(),
        )
    });
    let mut spans = Vec::new();
    let mut begin = 0;
    while begin < grouped.len() {
        let output = grouped[begin].0;
        let mut end = begin + 1;
        while end < grouped.len() && grouped[end].0 == output {
            end += 1;
        }
        spans.push(JobSpan::new(output, begin as u32, (end - begin) as u32));
        begin = end;
    }
    (grouped.into_iter().map(|(_, job)| job).collect(), spans)
}

#[derive(Clone, Copy)]
/// Proof that every job built under it passed `check_job`.
struct ValidatedJobInputs;

impl ValidatedJobInputs {
    #[inline]
    fn output_range(self, start: u64, len: u64) -> OutputRange {
        let end = start + len;
        debug_assert!(usize::try_from(start).is_ok());
        debug_assert!(usize::try_from(end).is_ok());
        // SAFETY: every materialized job passed `check_job` (in
        // `validate_job_inputs` or `build_jobs`' stage 1) before this value
        // was built, proving its ordered end fits the native address space.
        unsafe { OutputRange::new_unchecked(start as usize, len as usize) }
    }
}

/// The whole-link checks behind `ValidatedJobInputs`; each materialized job
/// must also pass `check_job`. Returns the prefix-table length.
fn check_job_tables(files: &[FileRef<'_>], layout: JobLayout<'_, '_>) -> Result<usize> {
    if files.len() > u32::MAX as usize {
        bail!("too many input files for copy jobs");
    }
    if layout.outsecs.len() > u32::MAX as usize {
        bail!("too many output sections for copy jobs");
    }
    if layout.placements.len() != files.len() {
        return Err(bald_error::internal(
            "internal error: input files and placement tables differ in length",
        ));
    }
    let mut total_sections = 0usize;
    for (file_index, object) in files.iter().enumerate() {
        let placements = &*layout.placements[file_index];
        if placements.len() != object.sections.len() {
            return Err(bald_error::internal(
                "internal error: input sections and placements differ in length",
            ));
        }
        total_sections = total_sections
            .checked_add(object.sections.len())
            .context("input-section count overflows address space")?;
    }
    if total_sections > u32::MAX as usize {
        bail!("too many input sections for copy jobs");
    }
    let starts_len = files
        .len()
        .checked_mul(layout.outsecs.len())
        .context("copy-job prefix table size overflows address space")?;
    Ok(starts_len)
}

/// Prove one materialized job's input and output ranges fit, so its output
/// range can be built unchecked.
#[inline]
fn check_job(
    object: &ObjectFile<'_>,
    section_id: InputSectionId,
    placement: &Placement,
    output: &OutputSection,
    deletions: &Deletions,
) -> Result<()> {
    let size = object
        .section_geometry(section_id.section().index())
        .0
        .checked_sub(deletions.total(section_id))
        .internal_context("internal error: relaxed bytes exceed input section size")?;
    let relative_end = placement
        .offset
        .checked_add(size)
        .internal_context("internal error: copy-job placement range overflows")?;
    if relative_end > output.size {
        return Err(bald_error::internal(
            "internal error: copy job extends outside its output section",
        ));
    }
    let output_end = output
        .offset
        .checked_add(relative_end)
        .internal_context("internal error: copy-job output range overflows")?;
    usize::try_from(output.offset)
        .map_err(|e| int_context(e, "copy-job output offset exceeds address space"))?;
    usize::try_from(output_end)
        .map_err(|e| int_context(e, "copy-job output end exceeds address space"))?;
    output
        .addr
        .checked_add(placement.offset)
        .internal_context("internal error: copy-job address overflows")?;
    Ok(())
}

/// `check_job_tables` and `check_job` for every job, before building any.
fn validate_job_inputs(
    files: &[FileRef<'_>],
    layout: JobLayout<'_, '_>,
) -> Result<ValidatedJobInputs> {
    check_job_tables(files, layout)?;
    files
        .par_iter()
        .enumerate()
        .try_for_each(|(file_index, object)| -> Result<()> {
            let placements = &*layout.placements[file_index];
            for (section_index, (section, placement)) in
                object.sections.iter().zip(placements).enumerate()
            {
                let Some(output_id) = placement.out_sec.output_section() else {
                    continue;
                };
                let output = layout.outsecs.get(output_id.index()).internal_context(
                    "internal error: copy-job placement references missing output section",
                )?;
                if section.sh_type == SHT_NOBITS
                    || section.sh_size == 0
                    || output.is_nobits()
                    || output.ignores_input_contents()
                    || output.flags & SHF_COMPRESSED != 0
                    || (!layout.icf_folded.is_empty()
                        && layout
                            .icf_folded
                            .contains(&InputSectionId::from_usize_unchecked(
                                file_index,
                                section_index,
                            )))
                {
                    continue;
                }
                let section_id = InputSectionId::from_usize_unchecked(file_index, section_index);
                check_job(object, section_id, placement, output, layout.deletions)?;
            }
            Ok(())
        })?;
    Ok(ValidatedJobInputs)
}

/// Folded COMDATs still feed ICF, unlike discarded duplicate COMDAT copies.
/// Keep ordinary folded sections on their existing ICF drift proof path.
pub fn record_folded_comdats(
    cache: cache::CacheRecorder<'_>,
    file_index: usize,
    object: FileRef<'_>,
    folded: &bald_folded_sections::FoldedSections,
) {
    let sections: Vec<_> = object
        .comdat_groups
        .iter()
        .flat_map(|group| group.members.iter().copied())
        .filter(|section| {
            folded.contains(&InputSectionId::from_usize_unchecked(
                file_index,
                section.index(),
            ))
        })
        .collect();
    if !sections.is_empty() {
        cache.record_opaque(object.cache_record, sections);
    }
}
