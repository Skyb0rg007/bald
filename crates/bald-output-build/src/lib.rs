pub mod symbol_metadata;
use anyhow::{Context, Result, bail};
use bald_address_domains::FileOffset;
use bald_elf_types::{SHF_COMPRESSED, SHT_NOBITS};
use bald_error::InternalErrorExt as _;
use bald_error::implementation::integer_context as int_context;
use bald_input_cache_state as cache;
use bald_input_cache_types::{SectionCopyRecord, SectionDeletion};
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, InputSectionId, ObjectFile, SectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Deletions;
use bald_layout_placement::Placement;
use bald_output_apply_types::{Job, JobSpan, OutputRange};
use bald_parallel_write::{UninitVec, assume_init_prefix};
use rayon::prelude::*;
/// Compressed contents and the output section that owns them.
pub struct DebugBlob {
    pub section: OutputSectionId,
    pub bytes: Vec<u8>,
}
const _: [(); std::mem::size_of::<(OutputSectionId, Vec<u8>)>()] = [(); std::mem::size_of::<DebugBlob>()];
#[derive(Clone, Copy)]
pub struct JobLayout<'a, 'link> {
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    /// See `bald_layout_types::SectionLayout::placement_candidates`.
    pub candidates: &'a [Option<&'link [u32]>],
    pub icf_folded: &'a bald_folded_sections::FoldedSections,
    pub deletions: &'a Deletions,
    /// `SectionLayout::linker_contents`: bytes the linker's own writers
    /// fill in sections that hold inputs too.
    pub linker_contents: &'a [(OutputSectionId, u64, u64)],
    /// Script data that restarts GNU padding. LLD fills whole input gaps
    /// before the late auxiliary writer overlays script bytes.
    pub script_writes: &'a [bald_layout_script_types::ScriptWrite],
    /// Build only these output sections' jobs (all when `None`).
    pub only: Option<&'a [bool]>,
}
impl<'a, 'link> JobLayout<'a, 'link> {
    pub fn of(layout: &'a bald_layout_types::Layout<'link>) -> Self {
        Self {
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            candidates: &layout.sections.placement_candidates,
            icf_folded: &layout.sections.icf_folded,
            deletions: &layout.relocations.deletions,
            linker_contents: &layout.sections.linker_contents,
            script_writes: if layout.target.lld { &[] } else { &layout.script.script_writes },
            only: None,
        }
    }
}

/// Build the copy jobs, grouped by output section, ascending in file order
/// within each group — the flat list the write phase consumes, plus one
/// [`JobSpan`] per non-empty group in ascending output-offset order.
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
        return Ok(build_sparse_jobs(cache_session, files, layout, validated, record));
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
            if self.0 == Self::RECOMPUTE.0 { recompute() } else { u64::from(self.0) }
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
    let stage = |(file_idx, obj): (usize, &FileRef<'link>)| -> Result<_> {
        // Most input sections do not become copy jobs. Leave the backing
        // table uninitialized and write the compact prefix once instead
        // of filling a slot per section before overwriting it.
        let (out, counts) = storage
            .with_arena(|arena| (arena.slice_uninit::<StagedJob>(obj.sections.len()), arena.slice_zeroed::<u32>(nsec)));
        let mut n = 0usize;
        let mut file_jobs = Vec::new();
        let mut file_dels = Vec::new();
        // Recording notes every empty section; otherwise only placement
        // candidates can be jobs, and their headers are all this reads.
        let listed = layout.candidates.get(file_idx).copied().flatten().filter(|_| !record);
        debug_assert!(bald_layout_placement::candidates_cover(layout.placements[file_idx], listed));
        for shndx in bald_layout_placement::Candidates::new(listed, obj.sections.len()) {
            let shdr = &obj.sections[shndx];
            let p = &layout.placements[file_idx][shndx];
            let Some(output_section) = p.out_sec.output_section() else {
                continue;
            };
            if layout.only.is_some_and(|only| !only.get(output_section.index()).is_some_and(|&built| built)) {
                continue;
            }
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
                .internal_context("internal error: copy-job placement references missing output section")?;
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
                - layout.deletions.total(InputSectionId::from_usize_unchecked(file_idx, shndx));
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
        let folded = if record { folded_comdats(file_idx, obj, layout.icf_folded) } else { Vec::new() };
        // SAFETY: slots 0..n were each initialized exactly once above;
        // slots n.. are never exposed.
        let out = unsafe { assume_init_prefix(out, n) };
        Ok(((out, &counts[..]), (obj.cache_record, file_jobs, file_dels, folded)))
    };
    let staged: Result<Vec<_>> = if rayon::current_num_threads() == 1 {
        files.iter().enumerate().map(stage).collect()
    } else {
        files.par_iter().enumerate().map(stage).collect()
    };
    let (per_file, placements): (Vec<_>, Vec<_>) = staged?.into_iter().unzip();
    if record {
        cache::record_placements(cache_session, placements);
    }
    let validated = ValidatedJobInputs;
    // Stage 2: totals per output section, group order, and each file's start
    // slot within each group.
    // Chunks of files sum their counts in parallel.
    let files_per_chunk = per_file.len().div_ceil(rayon::current_num_threads() * 2).max(256);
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
    let mut order: Vec<OutputSectionId> =
        (0..nsec).filter(|&i| totals[i] > 0).map(OutputSectionId::from_usize_unchecked).collect();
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
        let section = InputSectionId::new(bald_input_types::FileId::from_usize_unchecked(file_index), staged.shndx);
        let output_offset = staged.out_off.resolve(|| {
            let placement = &layout.placements[file_index][section_index];
            (output_section.offset + placement.offset).get()
        });
        let size = staged
            .size
            .resolve(|| files[file_index].section_geometry(section_index).0 - layout.deletions.total(section));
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
        (layout.outsecs[*output].offset, output.index(), job.section.file().index(), job.section.section().index())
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
        return Err(bald_error::internal("internal error: input files and placement tables differ in length"));
    }
    let mut total_sections = 0usize;
    for (file_index, object) in files.iter().enumerate() {
        let placements = &*layout.placements[file_index];
        if placements.len() != object.sections.len() {
            return Err(bald_error::internal("internal error: input sections and placements differ in length"));
        }
        total_sections =
            total_sections.checked_add(object.sections.len()).context("input-section count overflows address space")?;
    }
    if total_sections > u32::MAX as usize {
        bail!("too many input sections for copy jobs");
    }
    let starts_len =
        files.len().checked_mul(layout.outsecs.len()).context("copy-job prefix table size overflows address space")?;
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
    let relative_end =
        placement.offset.checked_add(size).internal_context("internal error: copy-job placement range overflows")?;
    if relative_end > output.size {
        return Err(bald_error::internal("internal error: copy job extends outside its output section"));
    }
    let output_end =
        output.offset.checked_add(relative_end).internal_context("internal error: copy-job output range overflows")?;
    usize::try_from(output.offset).map_err(|e| int_context(e, "copy-job output offset exceeds address space"))?;
    usize::try_from(output_end).map_err(|e| int_context(e, "copy-job output end exceeds address space"))?;
    output.addr.checked_add(placement.offset).internal_context("internal error: copy-job address overflows")?;
    Ok(())
}

/// `check_job_tables` and `check_job` for every job, before building any.
fn validate_job_inputs(files: &[FileRef<'_>], layout: JobLayout<'_, '_>) -> Result<ValidatedJobInputs> {
    check_job_tables(files, layout)?;
    files.par_iter().enumerate().try_for_each(|(file_index, object)| -> Result<()> {
        let placements = &*layout.placements[file_index];
        for (section_index, (section, placement)) in object.sections.iter().zip(placements).enumerate() {
            let Some(output_id) = placement.out_sec.output_section() else {
                continue;
            };
            let output = layout
                .outsecs
                .get(output_id.index())
                .internal_context("internal error: copy-job placement references missing output section")?;
            if section.sh_type == SHT_NOBITS
                || section.sh_size == 0
                || output.is_nobits()
                || output.ignores_input_contents()
                || output.flags & SHF_COMPRESSED != 0
                || (!layout.icf_folded.is_empty()
                    && layout.icf_folded.contains(&InputSectionId::from_usize_unchecked(file_index, section_index)))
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

fn folded_comdats(
    file_index: usize,
    object: FileRef<'_>,
    folded: &bald_folded_sections::FoldedSections,
) -> Vec<SectionId> {
    if folded.is_empty() {
        return Vec::new();
    }
    (object.comdat_groups.iter())
        .flat_map(|group| group.members.iter().copied())
        .filter(|section| folded.contains(&InputSectionId::from_usize_unchecked(file_index, section.index())))
        .collect()
}

/// Folded COMDATs still feed ICF, unlike discarded duplicate COMDAT copies.
/// Keep ordinary folded sections on their existing ICF drift proof path.
pub fn record_folded_comdats(
    cache: cache::CacheRecorder<'_>,
    file_index: usize,
    object: FileRef<'_>,
    folded: &bald_folded_sections::FoldedSections,
) {
    let sections = folded_comdats(file_index, object, folded);
    if !sections.is_empty() {
        cache.record_opaque(object.cache_record, sections);
    }
}
