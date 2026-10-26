use anyhow::{Context, Result};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHT_NOBITS};
use bald_error::InternalErrorExt as _;
use bald_input_cache_state as cache;
use bald_input_cache_types::{SectionCopyRecord, SectionDeletion};
use bald_input_types::{FileRef, InputSectionId, SectionId};
use bald_layout_merge_types::{MergeWrite, MergeWriteGroup, OutputSection};
use bald_output_apply::apply_relocations;
use bald_output_apply_types::prefetch_job_source;
use bald_output_apply_types::{Job, JobGap, JobSpan, OutputRange, RelocationLayout};
use bald_output_bytes::{copy_bytes, copy_bytes_unchecked};
use bald_output_digest::DIGEST_CHUNK;
use bald_parallel_write::SharedMut;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use std::sync::Mutex;

use crate::digest::{EarlyChunks, hash_and_discard_chunks, hash_missing_chunks};
use crate::validate::{validate_jobs, validate_reused_gaps, validate_spans};
use crate::{CopyRequest, EarlyDigest};

/// Proof from the copy preflight that the layout's content fits the mapped
/// output, for the fresh jobs and merge writes the retained plan omits.
#[derive(Clone, Copy)]
pub(super) struct ValidatedOutput {
    len: usize,
}

impl ValidatedOutput {
    #[inline]
    fn new(len: usize, content_end: u64) -> Result<Self> {
        let content_end =
            usize::try_from(content_end).context("output content end exceeds address space")?;
        if content_end > len {
            return Err(bald_error::internal(
                "internal error: output content extends past the mapped image",
            ));
        }
        Ok(Self { len })
    }

    #[inline]
    fn range(self, start: u64, len: u64) -> Result<OutputRange> {
        let start = usize::try_from(start).context("copy-job offset exceeds address space")?;
        let len = usize::try_from(len).context("copy-job size exceeds address space")?;
        let end = start
            .checked_add(len)
            .internal_context("internal error: copy-job output range overflows")?;
        if end > self.len {
            return Err(bald_error::internal(
                "internal error: copy job extends past the output image",
            ));
        }
        // SAFETY: the checked addition above proved this ordered range lies
        // inside the mapped output.
        Ok(unsafe { OutputRange::new_unchecked(start, len) })
    }

    #[inline]
    fn offset(self, offset: u64) -> usize {
        debug_assert!(offset <= self.len as u64);
        offset as usize
    }
}

struct JobWriter<'a, 'link> {
    reuse: Option<&'a bald_elf_reuse::Reuse>,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    layout: RelocationLayout<'a, 'link>,
    icf_folded: &'a bald_folded_sections::FoldedSections,
    error: &'a Mutex<Option<anyhow::Error>>,
    output: SharedMut<'a, u8>,
    validated: ValidatedOutput,
}

impl<'link> JobWriter<'_, 'link> {
    /// # Safety
    /// The job length must equal the section's byte length minus its deletions.
    /// Its output and gap ranges must be in bounds and disjoint from other jobs.
    /// A supplied source must be this job's unrelaxed section bytes.
    /// A reused output's gaps are cleared, or given `code_fill`'s padding in
    /// executable sections.
    unsafe fn run(
        &self,
        job: &Job,
        gap: Option<(JobGap, Option<Arch>)>,
        source: Option<&'link [u8]>,
    ) {
        let start = job.output.start();
        let end = job.output.end();
        if let Some((gap, code)) = gap {
            let fill = |range: &mut [u8], at: usize| match code {
                Some(arch) => {
                    bald_elf_code_fill::code_fill_for(arch, self.layout.lld, range, at as u64)
                }
                None => range.fill(0),
            };
            // SAFETY: validated jobs and their recorded gaps form disjoint,
            // in-bounds ranges, and this worker owns this job.
            unsafe {
                if gap.leading() > 0 {
                    let at = start - gap.leading();
                    fill(self.output.range(at..start), at);
                }
                if gap.trailing() > 0 {
                    fill(self.output.range(end..end + gap.trailing()), end);
                }
            }
        }
        // SAFETY: `validate_jobs` proved the jobs are in bounds and disjoint;
        // the parallel iterator assigns this job to one worker.
        let destination = unsafe { self.output.range(start..end) };
        let result = (|| -> Result<()> {
            let object = &self.files[job.section.file().index()];
            let section_index = job.section.section().index();
            let source = match source {
                Some(source) => source,
                None => object.section_bytes(section_index)?,
            };
            let relaxed = self.layout.deletions.relaxed(job.section, source);
            let identity = self
                .reuse
                .and_then(|r| r.key(job, source, &relaxed, self.layout, self.resolution));
            if let Some((reuse, identity)) = self.reuse.zip(identity)
                && reuse.replay(
                    job,
                    identity,
                    destination,
                    self.layout,
                    !object.relas_for(section_index)?.is_empty(),
                )
            {
                return Ok(());
            }
            // SAFETY: the caller proved the job length. Immutable deletion
            // ranges and checked totals preserve it when materializing bytes.
            unsafe {
                copy_section_bytes(destination, &relaxed);
            }
            apply_relocations(
                job,
                destination,
                object,
                self.resolution,
                &self.layout,
                source,
            )?;
            let placement = self.layout.placements[job.section.file().index()][section_index];
            let output = &self.layout.outsecs[placement.out_sec.output_index()];
            if let Some(array) = bald_layout_placement::legacy::Array::for_section(
                object,
                section_index,
                &output.name,
            )? {
                array.reverse(destination);
            }
            if let Some((reuse, identity)) = self.reuse.zip(identity) {
                reuse.record(job, identity, destination, self.layout);
            }
            Ok(())
        })();
        if let Err(error) = result {
            *self
                .error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
        }
    }
}

/// # Safety
/// Source and destination must have equal lengths.
unsafe fn copy_section_bytes(destination: &mut [u8], source: &[u8]) {
    let workers = rayon::current_num_threads();
    let Some(chunk) =
        bald_output_policy::output::PRODUCTION.large_section_copy_chunk(source.len(), workers)
    else {
        // SAFETY: equal lengths are the caller's contract.
        unsafe { copy_bytes_unchecked(destination, source) };
        return;
    };
    source
        .par_chunks(chunk)
        .zip(destination.par_chunks_mut(chunk))
        .for_each(|(source, destination)| destination.copy_from_slice(source));
}

#[derive(Clone, Copy)]
struct MergeWriter<'a> {
    groups: &'a [MergeWriteGroup<'a>],
    outsecs: &'a [OutputSection],
    output: SharedMut<'a, u8>,
    early_digest: Option<(EarlyDigest<'a>, &'a EarlyChunks)>,
    validated: ValidatedOutput,
    compare_metadata: bool,
}

impl MergeWriter<'_> {
    fn write(self, split: bool) {
        let split_chunk = split.then_some(4096usize);
        self.groups.par_iter().for_each(|group| {
            let output_section = &self.outsecs[group.outsec.index()];
            if output_section.flags & SHF_COMPRESSED != 0 {
                return;
            }
            let base = self.validated.offset(output_section.offset);
            let compare = self.compare_metadata && output_section.flags & SHF_ALLOC == 0;
            let write_chunk = |writes: &[MergeWrite<'_>]| {
                for write in writes {
                    let start = base + write.out_off as usize;
                    let source = write.bytes();
                    let len = source.len();
                    // SAFETY: dedup assigned each retained merge write a
                    // distinct in-bounds fragment range.
                    let destination = unsafe { self.output.range(start..start + len) };
                    if !compare || destination != source {
                        copy_bytes(destination, source);
                    }
                }
            };
            if let Some(chunk) = split_chunk.filter(|&size| group.writes().len() > size * 2) {
                group.writes().par_chunks(chunk).for_each(write_chunk);
            } else {
                write_chunk(group.writes());
            }
            if let Some((digest, chunks)) = self
                .early_digest
                .filter(|_| output_section.flags & SHF_EXECINSTR == 0)
            {
                let (first, last) = group.first_and_last();
                let first_byte = base + first.out_off as usize;
                let end_byte = base + last.out_off as usize + last.bytes().len();
                let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
                let end_chunk = (end_byte / DIGEST_CHUNK).min(digest.boundary_chunk);
                hash_and_discard_chunks(
                    self.output.as_mut_ptr() as usize,
                    (first_chunk, end_chunk),
                    (chunks, true),
                    digest.early_partials,
                );
            }
        });
    }
}

struct OrderedCopy<'a, 'writer, 'link> {
    jobs: &'a [Job],
    spans: &'a [JobSpan],
    writer: &'writer JobWriter<'a, 'link>,
    merge: MergeWriter<'a>,
}

impl OrderedCopy<'_, '_, '_> {
    fn run(self, chunk_bytes: usize, overlap_merge: bool) {
        let mut pieces = Vec::<(usize, usize, usize)>::new();
        let mut span_piece_counts = Vec::with_capacity(self.spans.len());
        for (span_index, span) in self.spans.iter().enumerate() {
            let range = span.range();
            let mut first = range.start;
            let end = range.end;
            let mut count = 0usize;
            while first < end {
                let base = self.jobs[first].output.start();
                let mut next = first + 1;
                while next < end && self.jobs[next].output.end() - base <= chunk_bytes {
                    next += 1;
                }
                pieces.push((span_index, first, next));
                count += 1;
                first = next;
            }
            span_piece_counts.push(count);
        }
        let pieces_left: Vec<std::sync::atomic::AtomicUsize> = span_piece_counts
            .into_iter()
            .map(std::sync::atomic::AtomicUsize::new)
            .collect();
        let run = || {
            pieces.par_iter().for_each(|&(span_index, start, end)| {
                for (index, job) in self.jobs.iter().enumerate().take(end).skip(start) {
                    prefetch_job_source(self.writer.files, self.jobs, index, true);
                    // SAFETY: run's preflight validated all retained jobs;
                    // these chunks partition their non-overlapping ranges.
                    unsafe { self.writer.run(job, None, None) };
                }
                if let Some((digest, chunks)) = self.merge.early_digest {
                    self.digest_piece((digest, chunks), span_index, (start, end), &pieces_left);
                }
            });
        };
        if overlap_merge {
            rayon::join(run, || self.merge.write(true));
        } else {
            run();
        }
    }

    fn digest_piece(
        &self,
        (digest, chunks): (EarlyDigest<'_>, &EarlyChunks),
        span_index: usize,
        (start, end): (usize, usize),
        pieces_left: &[std::sync::atomic::AtomicUsize],
    ) {
        let output_section = &self.merge.outsecs[self.spans[span_index].output_section.index()];
        // Executable padding is filled concurrently with these copy jobs.
        // Hash executable chunks only after both writers have completed.
        if output_section.flags & SHF_EXECINSTR != 0 {
            return;
        }
        let first_byte = self.jobs[start].output.start();
        let end_byte = self.jobs[end - 1].output.end();
        let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
        let end_chunk = (end_byte / DIGEST_CHUNK).min(digest.boundary_chunk);
        hash_and_discard_chunks(
            self.merge.output.as_mut_ptr() as usize,
            (first_chunk, end_chunk),
            (chunks, false),
            digest.early_partials,
        );
        if output_section.flags & SHF_ALLOC != 0
            || pieces_left[span_index].fetch_sub(1, std::sync::atomic::Ordering::AcqRel) != 1
        {
            return;
        }
        let first_chunk = self
            .writer
            .validated
            .offset(output_section.offset)
            .div_ceil(DIGEST_CHUNK)
            .max(1);
        let end_chunk = (self
            .writer
            .validated
            .offset(output_section.offset + output_section.size)
            / DIGEST_CHUNK)
            .min(digest.boundary_chunk);
        hash_missing_chunks(
            self.merge.output.as_mut_ptr() as usize,
            first_chunk,
            end_chunk,
            chunks,
            digest.early_partials,
        );
    }
}

#[derive(Clone, Copy)]
pub(super) struct CopyRun {
    overlap_merge: bool,
    validated: ValidatedOutput,
    compare_metadata: bool,
}

impl CopyRun {
    pub(super) const fn overlapped_merge(self) -> bool {
        self.overlap_merge
    }
}

pub(super) fn run<'a>(
    request: &CopyRequest<'a, '_>,
    chunks: Option<&'a EarlyChunks>,
    copy_error: &Mutex<Option<anyhow::Error>>,
    output: SharedMut<'_, u8>,
) -> Result<CopyRun> {
    let output_len = output.len();
    let validated = ValidatedOutput::new(output_len, request.inputs.layout.image.file_data_end)?;
    validate_jobs(
        request.plan.jobs,
        request.inputs.files,
        request.inputs.layout.relocation.deletions,
        output_len,
    )?;
    validate_spans(
        request.plan.jobs,
        request.plan.spans,
        request.inputs.layout.relocation.outsecs,
        output_len,
    )?;
    if request.mode.reused {
        validate_reused_gaps(
            request.plan.jobs,
            request.plan.spans,
            request.plan.job_gaps,
            request.inputs.layout.relocation.outsecs,
        )?;
    }
    let overlap_merge = bald_output_content_tables::merge::overlap_retained(
        request.inputs.layout.merge_writes.groups(),
        request.mode.reused,
        request.mode.prepared_covers_output,
        request.mode.retained_merge_bytes,
        output_len,
    );
    let layout = request.inputs.layout;
    let writer = JobWriter {
        reuse: request.inputs.reuse,
        files: request.inputs.files,
        resolution: request.inputs.resolution,
        layout: layout.relocation,
        icf_folded: layout.icf_folded,
        error: copy_error,
        output,
        validated,
    };
    // The existing comparison route proves the eight/sixteen-worker classes.
    // Raw merged metadata has no relocations; exact identity avoids stores.
    let compare_metadata = request.mode.reused
        && request.mode.compare_reused
        && request.inputs.reuse.is_none()
        && (output_len >= 1 << 30 || rayon::current_num_threads() == 16)
        && matches!(rayon::current_num_threads(), 8 | 16);
    let merge = MergeWriter {
        groups: request.inputs.layout.merge_writes.groups(),
        outsecs: request.inputs.layout.relocation.outsecs,
        output,
        early_digest: request.early_digest.zip(chunks),
        validated,
        compare_metadata,
    };
    if request.mode.reused && request.mode.compare_reused {
        run_compared(&writer, request, output);
    } else if request.mode.reused {
        // Jobs pad their own gaps, so executable sections need no separate
        // code-fill pass over bytes the jobs just wrote.
        let arch = layout.relocation.arch;
        request.plan.spans.par_iter().for_each(|span| {
            let section = &layout.relocation.outsecs[span.output_section.index()];
            let code = (section.flags & SHF_EXECINSTR != 0).then_some(arch);
            let range = span.range();
            let jobs = &request.plan.jobs[range.clone()];
            jobs.par_iter().enumerate().for_each(|(index, job)| {
                prefetch_job_source(writer.files, jobs, index, true);
                let gap = request.plan.job_gaps[range.start + index];
                // SAFETY: validate_jobs and validate_reused_gaps proved the
                // source lengths and the disjoint output/gap ranges above.
                unsafe { writer.run(job, Some((gap, code)), None) };
            });
        });
    } else if let Some(chunk_bytes) = request.plan.ordered_chunk_bytes {
        OrderedCopy {
            jobs: request.plan.jobs,
            spans: request.plan.spans,
            writer: &writer,
            merge,
        }
        .run(chunk_bytes, overlap_merge);
    } else {
        run_fresh(
            request.inputs.cache,
            &writer,
            merge,
            overlap_merge,
            request.mode.prepared_covers_output,
        )?;
    }
    Ok(CopyRun {
        overlap_merge,
        validated,
        compare_metadata,
    })
}

pub(super) fn write_retained_merge(
    groups: &[MergeWriteGroup<'_>],
    outsecs: &[OutputSection],
    output: SharedMut<'_, u8>,
    early_digest: Option<(EarlyDigest<'_>, &EarlyChunks)>,
    split: bool,
    proof: CopyRun,
) {
    MergeWriter {
        groups,
        outsecs,
        output,
        early_digest,
        validated: proof.validated,
        compare_metadata: proof.compare_metadata,
    }
    .write(split);
}

fn run_fresh<'link>(
    cache_ref: cache::CacheRecorder<'_>,
    writer: &JobWriter<'_, 'link>,
    merge: MergeWriter<'_>,
    overlap_merge: bool,
    prepared_covers_output: bool,
) -> Result<()> {
    if writer.layout.placements.len() != writer.files.len() {
        return Err(bald_error::internal(
            "internal error: input files and placement tables differ in length",
        ));
    }
    let run = || -> Result<()> {
        let record = cache_ref.is_enabled();
        let run_file = |file_index: usize, object: FileRef<'link>| -> Result<()> {
            let placements =
                writer.layout.placements.get(file_index).internal_context(
                    "internal error: copy job references missing placement table",
                )?;
            if placements.len() != object.sections.len() {
                return Err(bald_error::internal(
                    "internal error: input sections and placements differ in length",
                ));
            }
            let mut file_jobs = Vec::new();
            let mut file_dels = Vec::new();
            for (section_index, (section, placement)) in
                object.sections.iter().zip(&**placements).enumerate()
            {
                let Some(output_id) = placement.out_sec.output_section() else {
                    continue;
                };
                let section_id = InputSectionId::from_usize_unchecked(file_index, section_index);
                if section.sh_type == SHT_NOBITS
                    || section.sh_size == 0
                    || (!writer.icf_folded.is_empty() && writer.icf_folded.contains(&section_id))
                {
                    continue;
                }
                let output_section = writer
                    .layout
                    .outsecs
                    .get(output_id.index())
                    .internal_context(
                        "internal error: fresh copy job references missing output section",
                    )?;
                if output_section.is_nobits()
                    || output_section.ignores_input_contents()
                    || output_section.flags & SHF_COMPRESSED != 0
                {
                    continue;
                }
                let source = object.section_bytes(section_index)?;
                let size = (source.len() as u64)
                    .checked_sub(writer.layout.deletions.total(section_id))
                    .internal_context("internal error: relaxed bytes exceed input section size")?;
                let relative_end = placement
                    .offset
                    .checked_add(size)
                    .internal_context("internal error: fresh copy-job range overflows")?;
                if relative_end > output_section.size {
                    return Err(bald_error::internal(
                        "internal error: fresh copy job extends outside its output section",
                    ));
                }
                let output_offset = output_section
                    .offset
                    .checked_add(placement.offset)
                    .internal_context("internal error: fresh copy-job output range overflows")?;
                let job = Job {
                    section: section_id,
                    output: writer.validated.range(output_offset, size)?,
                    addr: output_section
                        .addr
                        .checked_add(placement.offset)
                        .internal_context("internal error: fresh copy-job address overflows")?,
                };
                if record {
                    let section = SectionId::from_usize_unchecked(section_index);
                    file_jobs.push(SectionCopyRecord::new(section, output_offset, size));
                    file_dels.extend(
                        writer
                            .layout
                            .deletions
                            .ranges(section_id)
                            .iter()
                            .map(|&(start, len)| SectionDeletion::new(section, start, len)),
                    );
                }
                // SAFETY: size came from the source byte slice minus checked
                // deletion totals, bounds and disjoint finalized placements.
                unsafe { writer.run(&job, None, Some(source)) };
            }
            if record && !file_jobs.is_empty() {
                cache::record_jobs(cache_ref, object.cache_record, file_jobs, file_dels);
            }
            if record && !writer.icf_folded.is_empty() {
                bald_output_build::record_folded_comdats(
                    cache_ref,
                    file_index,
                    object,
                    writer.icf_folded,
                );
            }
            Ok(())
        };
        let largest = bald_output_policy::output::PRODUCTION
            .consider_heavy_copy_file(writer.files.len())
            .then(|| {
                writer
                    .files
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, object)| object.data.len())
                    .expect("nonempty input set")
            });
        // A run of expensive neighboring files can otherwise end up in one
        // Rayon leaf, leaving no remaining work for another worker to steal.
        // Prepared outputs retain their existing scheduling: copying need
        // not be the task that holds up completion once its faults are hidden.
        let max_files_per_job = if !prepared_covers_output
            && largest.is_some_and(|(_, object)| {
                bald_output_policy::output::PRODUCTION.fine_copy_grain(object.data.len())
            })
            && rayon::current_num_threads() > 1
        {
            1
        } else {
            usize::MAX
        };
        let heavy = largest.filter(|(_, object)| {
            bald_output_policy::output::PRODUCTION.heavy_copy_file(object.data.len())
        });
        if let Some((heavy_index, &heavy_object)) = heavy {
            let (before, from_heavy) = writer.files.split_at(heavy_index);
            let after = &from_heavy[1..];
            let (heavy_result, other_result) = rayon::join(
                || run_file(heavy_index, heavy_object),
                || -> Result<()> {
                    let (before_result, after_result) = rayon::join(
                        || {
                            before
                                .par_iter()
                                .with_max_len(max_files_per_job)
                                .enumerate()
                                .try_for_each(|(index, &object)| run_file(index, object))
                        },
                        || {
                            after
                                .par_iter()
                                .with_max_len(max_files_per_job)
                                .enumerate()
                                .try_for_each(|(index, &object)| {
                                    run_file(heavy_index + 1 + index, object)
                                })
                        },
                    );
                    before_result?;
                    after_result
                },
            );
            heavy_result?;
            other_result?;
        } else {
            writer
                .files
                .par_iter()
                .with_max_len(max_files_per_job)
                .enumerate()
                .try_for_each(|(index, &object)| run_file(index, object))?;
        }
        Ok(())
    };
    if overlap_merge {
        let (result, ()) = rayon::join(run, || merge.write(true));
        result
    } else {
        run()
    }
}

// Keep optional materialization and its callback out of the ordinary copy loop.
#[inline(never)]
fn run_compared(
    writer: &JobWriter<'_, '_>,
    request: &CopyRequest<'_, '_>,
    output: SharedMut<'_, u8>,
) {
    let context = bald_output_compare::Context {
        files: writer.files,
        resolution: writer.resolution,
        layout: writer.layout,
        reuse: writer.reuse,
    };
    // SAFETY: the ordinary run preflight validated these same jobs/spans/gaps
    // and their ownership before selecting either writer. Fallback jobs use
    // the same proof and original writer without an alternate destination.
    unsafe {
        bald_output_compare::run(
            &context,
            (request.plan.jobs, request.plan.spans, request.plan.job_gaps),
            output,
            writer.error,
            |job, gap| writer.run(job, Some(gap), None),
        );
    }
}
