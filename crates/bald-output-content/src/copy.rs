use std::sync::Mutex;

use anyhow::{Context, Result, bail};
use bald_elf::{SHF_ALLOC, SHF_COMPRESSED, SHT_NOBITS};
use bald_input_cache_state as cache;
use bald_input_types::{FileRef, InputSectionId, SectionId};
use bald_layout_merge_types::{MergeWrite, MergeWriteGroup, OutputSection, OutputSectionId};
use bald_layout_types::{DROPPED, EH_FRAME_SEC, MERGE_SEC};
use bald_output_apply::apply_relocations;
use bald_output_apply_types::{Job, JobGap, JobSpan, RelocationLayout};
use bald_output_io::copy_bytes;
use bald_output_patch::DIGEST_CHUNK;
use bald_parallel_write::SharedMut;
use bald_resolve_types::Resolution;
use rayon::prelude::*;

use crate::digest::{hash_and_discard_chunks, hash_missing_chunks};
use crate::{CopyRequest, EarlyDigest};

const MERGE_OVERLAP_MIN_BYTES: u64 = 40 << 20;

struct JobWriter<'a, 'link> {
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    layout: RelocationLayout<'a, 'link>,
    icf_folded: &'a rustc_hash::FxHashSet<InputSectionId>,
    error: &'a Mutex<Option<anyhow::Error>>,
    output: SharedMut<'a, u8>,
}

impl JobWriter<'_, '_> {
    fn run(&self, job: &Job, gap: Option<JobGap>) {
        let start = usize::try_from(job.out_off).expect("prevalidated output offset");
        let size = usize::try_from(job.size).expect("prevalidated output size");
        let end = start + size;
        if let Some(gap) = gap {
            // SAFETY: validated jobs and their recorded gaps form disjoint,
            // in-bounds ranges, and this worker owns this job.
            unsafe {
                if gap.leading > 0 {
                    self.output
                        .range(
                            start - usize::try_from(gap.leading).expect("prevalidated leading gap")
                                ..start,
                        )
                        .fill(0);
                }
                if gap.trailing > 0 {
                    self.output
                        .range(
                            end..end
                                + usize::try_from(gap.trailing).expect("prevalidated trailing gap"),
                        )
                        .fill(0);
                }
            }
        }
        // SAFETY: `validate_jobs` proved the jobs are in bounds and disjoint;
        // the parallel iterator assigns this job to one worker.
        let destination = unsafe { self.output.range(start..end) };
        let result = (|| -> Result<()> {
            let object = &self.files[job.section.file().index()];
            let section_index = job.section.section().index();
            let source = object.section_bytes(section_index)?;
            copy_bytes(
                destination,
                &self.layout.deletions.relaxed(job.section, source),
            );
            apply_relocations(
                job,
                destination,
                object,
                self.resolution,
                &self.layout,
                source,
            )
        })();
        if let Err(error) = result {
            *self
                .error
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
        }
    }
}

#[derive(Clone, Copy)]
struct MergeWriter<'a> {
    groups: &'a [MergeWriteGroup],
    outsecs: &'a [OutputSection],
    output: SharedMut<'a, u8>,
    early_digest: Option<EarlyDigest<'a>>,
}

impl MergeWriter<'_> {
    fn write(self, split: bool) {
        let split_chunk = split.then_some(4096usize);
        self.groups.par_iter().for_each(|group| {
            let output_section = &self.outsecs[group.outsec.index()];
            if output_section.flags & SHF_COMPRESSED != 0 {
                return;
            }
            let base = usize::try_from(output_section.offset).expect("prevalidated merge offset");
            let write_chunk = |writes: &[MergeWrite]| {
                for write in writes {
                    let start = base
                        + usize::try_from(write.out_off).expect("prevalidated merge write offset");
                    let len = usize::try_from(write.len).expect("prevalidated merge write length");
                    // SAFETY: dedup assigned each retained merge write a
                    // distinct in-bounds fragment range.
                    let destination = unsafe { self.output.range(start..start + len) };
                    copy_bytes(destination, write.bytes());
                }
            };
            if let Some(chunk) = split_chunk.filter(|&size| group.writes.len() > size * 2) {
                group.writes.par_chunks(chunk).for_each(write_chunk);
            } else {
                write_chunk(&group.writes);
            }
            if let Some(digest) = self.early_digest {
                let first = &group.writes[0];
                let last = group.writes.last().expect("merge write group is nonempty");
                let first_byte =
                    base + usize::try_from(first.out_off).expect("prevalidated merge write offset");
                let end_byte = base
                    + usize::try_from(last.out_off).expect("prevalidated merge write offset")
                    + usize::try_from(last.len).expect("prevalidated merge write length");
                let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
                let end_chunk = (end_byte / DIGEST_CHUNK).min(digest.boundary_chunk);
                hash_and_discard_chunks(
                    self.output.as_mut_ptr() as usize,
                    first_chunk,
                    end_chunk,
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
    fn run(self, chunk_bytes: u64, overlap_merge: bool) {
        let mut pieces = Vec::<(usize, usize, usize)>::new();
        let mut span_piece_counts = Vec::with_capacity(self.spans.len());
        for (span_index, span) in self.spans.iter().enumerate() {
            let mut first = usize::try_from(span.start).expect("prevalidated job span start");
            let end = first + usize::try_from(span.len).expect("prevalidated job span length");
            let mut count = 0usize;
            while first < end {
                let base = self.jobs[first].out_off;
                let mut next = first + 1;
                while next < end
                    && self.jobs[next].out_off + self.jobs[next].size - base <= chunk_bytes
                {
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
                for job in &self.jobs[start..end] {
                    self.writer.run(job, None);
                }
                if let Some(digest) = self.merge.early_digest {
                    self.digest_piece(digest, span_index, start, end, &pieces_left);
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
        digest: EarlyDigest<'_>,
        span_index: usize,
        start: usize,
        end: usize,
        pieces_left: &[std::sync::atomic::AtomicUsize],
    ) {
        let first_byte =
            usize::try_from(self.jobs[start].out_off).expect("prevalidated output offset");
        let end_byte = usize::try_from(self.jobs[end - 1].out_off + self.jobs[end - 1].size)
            .expect("prevalidated output end");
        let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
        let end_chunk = (end_byte / DIGEST_CHUNK).min(digest.boundary_chunk);
        hash_and_discard_chunks(
            self.merge.output.as_mut_ptr() as usize,
            first_chunk,
            end_chunk,
            digest.early_partials,
        );
        if self.merge.outsecs[self.spans[span_index].output_section.index()].flags & SHF_ALLOC != 0
            || pieces_left[span_index].fetch_sub(1, std::sync::atomic::Ordering::AcqRel) != 1
        {
            return;
        }
        let output_section = &self.merge.outsecs[self.spans[span_index].output_section.index()];
        let first_chunk = usize::try_from(output_section.offset)
            .expect("prevalidated output-section offset")
            .div_ceil(DIGEST_CHUNK)
            .max(1);
        let end_chunk = (usize::try_from(output_section.offset + output_section.size)
            .expect("prevalidated output-section end")
            / DIGEST_CHUNK)
            .min(digest.boundary_chunk);
        hash_missing_chunks(
            self.merge.output.as_mut_ptr() as usize,
            first_chunk,
            end_chunk,
            digest.early_partials,
        );
    }
}

pub(super) fn run(
    request: &CopyRequest<'_, '_>,
    copy_error: &Mutex<Option<anyhow::Error>>,
    output: SharedMut<'_, u8>,
) -> Result<bool> {
    let output_len = output.len();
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
    validate_retained_merge(
        request.inputs.layout.merge_writes,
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
    } else if request.plan.ordered_chunk_bytes.is_none() {
        validate_fresh_jobs(request, output_len)?;
    }
    let overlap_merge =
        should_overlap_merge(request.inputs.layout.merge_writes, request.mode, output_len);
    let layout = request.inputs.layout;
    let writer = JobWriter {
        files: request.inputs.files,
        resolution: request.inputs.resolution,
        layout: layout.relocation,
        icf_folded: layout.icf_folded,
        error: copy_error,
        output,
    };
    let merge = MergeWriter {
        groups: request.inputs.layout.merge_writes,
        outsecs: request.inputs.layout.relocation.outsecs,
        output,
        early_digest: request.early_digest,
    };
    if request.mode.reused {
        request
            .plan
            .jobs
            .par_iter()
            .enumerate()
            .for_each(|(index, job)| writer.run(job, request.plan.job_gaps.get(index).copied()));
    } else if let Some(chunk_bytes) = request.plan.ordered_chunk_bytes {
        OrderedCopy {
            jobs: request.plan.jobs,
            spans: request.plan.spans,
            writer: &writer,
            merge,
        }
        .run(chunk_bytes, overlap_merge);
    } else {
        run_fresh(request.inputs.cache, &writer, merge, overlap_merge);
    }
    if request.mode.reused {
        // SAFETY: all copy and merge workers have joined; code fill writes only
        // gaps between their completed ranges.
        let output = unsafe { output.as_mut_slice() };
        bald_output_code_fill::write_code_fill(
            output,
            request.inputs.files,
            request.inputs.layout.code_fill(),
        );
    }
    Ok(overlap_merge)
}

pub(super) fn write_retained_merge(
    groups: &[MergeWriteGroup],
    outsecs: &[OutputSection],
    output: SharedMut<'_, u8>,
    early_digest: Option<EarlyDigest<'_>>,
    split: bool,
) {
    MergeWriter {
        groups,
        outsecs,
        output,
        early_digest,
    }
    .write(split);
}

fn validate_jobs(
    jobs: &[Job],
    files: &[FileRef<'_>],
    deletions: &bald_layout_types::Deletions,
    output_len: usize,
) -> Result<()> {
    let output_len = u64::try_from(output_len).context("output image exceeds 64-bit offsets")?;
    let mut consumed = 0u64;
    for job in jobs {
        let Some(end) = job.out_off.checked_add(job.size) else {
            bail!("internal error: copy job output range overflows");
        };
        if job.out_off < consumed || end > output_len {
            bail!("internal error: overlapping output ranges");
        }
        consumed = end;
    }
    jobs.par_iter().try_for_each(|job| -> Result<()> {
        let object = files.get(job.section.file().index()).with_context(|| {
            format!(
                "internal error: copy job references missing input file {}",
                job.section.file().index()
            )
        })?;
        let section_index = job.section.section().index();
        let source = object.section_bytes(section_index)?;
        let source_size = u64::try_from(source.len()).context("input section is too large")?;
        let copied_size = source_size
            .checked_sub(deletions.total(job.section))
            .context("internal error: relaxed bytes exceed input section size")?;
        if copied_size != job.size {
            bail!(
                "internal error: copy job size {} does not match input section size {copied_size}",
                job.size
            );
        }
        Ok(())
    })
}

fn validate_spans(
    jobs: &[Job],
    spans: &[JobSpan],
    outsecs: &[OutputSection],
    output_len: usize,
) -> Result<()> {
    if jobs.is_empty() {
        if spans.is_empty() {
            return Ok(());
        }
        bail!("internal error: job spans exist without copy jobs");
    }
    let output_len = u64::try_from(output_len).context("output image exceeds 64-bit offsets")?;
    let mut next_job = 0usize;
    let mut seen = vec![false; outsecs.len()];
    for span in spans {
        let start = usize::try_from(span.start).context("job span start exceeds address space")?;
        let len = usize::try_from(span.len).context("job span length exceeds address space")?;
        let end = start
            .checked_add(len)
            .context("internal error: job span range overflows")?;
        if len == 0 || start != next_job || end > jobs.len() {
            bail!("internal error: job spans do not partition the copy jobs");
        }
        let section_index = span.output_section.index();
        let output_section = outsecs
            .get(section_index)
            .with_context(|| format!("internal error: missing output section {section_index}"))?;
        if std::mem::replace(&mut seen[section_index], true) {
            bail!("internal error: duplicate copy-job output-section span");
        }
        let section_end = output_section
            .offset
            .checked_add(output_section.size)
            .context("internal error: output-section range overflows")?;
        if section_end > output_len {
            bail!("internal error: output section extends past the output image");
        }
        for job in &jobs[start..end] {
            let job_end = job
                .out_off
                .checked_add(job.size)
                .context("internal error: copy-job range overflows")?;
            if job.out_off < output_section.offset || job_end > section_end {
                bail!("internal error: copy job extends outside its output section");
            }
        }
        next_job = end;
    }
    if next_job != jobs.len() {
        bail!("internal error: job spans do not cover every copy job");
    }
    Ok(())
}

fn validate_reused_gaps(
    jobs: &[Job],
    spans: &[JobSpan],
    gaps: &[JobGap],
    outsecs: &[OutputSection],
) -> Result<()> {
    if gaps.len() != jobs.len() {
        bail!("internal error: reused copy jobs and gap records differ in length");
    }
    for span in spans {
        let start = usize::try_from(span.start).context("job span start exceeds address space")?;
        let end = start
            .checked_add(
                usize::try_from(span.len).context("job span length exceeds address space")?,
            )
            .context("internal error: job span range overflows")?;
        let output_section = &outsecs[span.output_section.index()];
        let section_end = output_section
            .offset
            .checked_add(output_section.size)
            .context("internal error: output-section range overflows")?;
        let mut previous_end = output_section.offset;
        for (offset, job) in jobs[start..end].iter().enumerate() {
            let gap = gaps[start + offset];
            let leading = job
                .out_off
                .checked_sub(previous_end)
                .context("internal error: reused copy-job ranges overlap")?;
            let expected_leading = u32::try_from(leading)
                .context("reused output gap exceeds the supported 4 GiB limit")?;
            let job_end = job
                .out_off
                .checked_add(job.size)
                .context("internal error: copy-job range overflows")?;
            let expected_trailing = if offset + 1 == end - start {
                u32::try_from(
                    section_end
                        .checked_sub(job_end)
                        .context("internal error: reused copy job exceeds its output section")?,
                )
                .context("reused output gap exceeds the supported 4 GiB limit")?
            } else {
                0
            };
            if gap.leading != expected_leading || gap.trailing != expected_trailing {
                bail!("internal error: reused copy-job gap metadata is inconsistent");
            }
            previous_end = job_end;
        }
    }
    Ok(())
}

fn validate_retained_merge(
    groups: &[MergeWriteGroup],
    outsecs: &[OutputSection],
    output_len: usize,
) -> Result<()> {
    let output_len = u64::try_from(output_len).context("output image exceeds 64-bit offsets")?;
    let mut group_ranges: Vec<(OutputSectionId, u64, u64)> = groups
        .par_iter()
        .map(|group| -> Result<_> {
            let section_index = group.outsec.index();
            let output_section = outsecs.get(section_index).with_context(|| {
                format!(
                    "internal error: retained merge references missing output section {section_index}"
                )
            })?;
            if output_section.flags & SHF_COMPRESSED != 0 {
                return Ok(None);
            }
            let section_end = output_section
                .offset
                .checked_add(output_section.size)
                .context("internal error: merge output-section range overflows")?;
            if section_end > output_len {
                bail!("internal error: merge output section extends past the output image");
            }
            let Some(first) = group.writes.first() else {
                bail!("internal error: retained merge write group is empty");
            };
            let mut previous_end = 0u64;
            for write in &group.writes {
                let start = u64::from(write.out_off);
                let end = start
                    .checked_add(u64::from(write.len))
                    .context("internal error: retained merge write range overflows")?;
                if start < previous_end || end > output_section.size {
                    bail!(
                        "internal error: retained merge write ranges overlap or exceed their section"
                    );
                }
                previous_end = end;
            }
            Ok(Some((
                group.outsec,
                u64::from(first.out_off),
                previous_end,
            )))
        })
        .filter_map(|range| match range {
            Ok(Some(range)) => Some(Ok(range)),
            Ok(None) => None,
            Err(error) => Some(Err(error)),
        })
        .collect::<Result<_>>()?;
    group_ranges.sort_unstable();
    for pair in group_ranges.windows(2) {
        if pair[0].0 == pair[1].0 && pair[1].1 < pair[0].2 {
            bail!("internal error: retained merge write groups overlap");
        }
    }
    Ok(())
}

fn validate_fresh_jobs(request: &CopyRequest<'_, '_>, output_len: usize) -> Result<()> {
    let files = request.inputs.files;
    let icf_folded = request.inputs.layout.icf_folded;
    let layout = request.inputs.layout.relocation;
    if layout.placements.len() != files.len() {
        bail!("internal error: input files and placement tables differ in length");
    }
    let output_len = u64::try_from(output_len).context("output image exceeds 64-bit offsets")?;
    for (placements, object) in layout.placements.iter().zip(files) {
        if placements.len() != object.sections.len() {
            bail!("internal error: input sections and placements differ in length");
        }
    }
    files
        .par_iter()
        .enumerate()
        .try_for_each(|(file_index, object)| -> Result<()> {
            let placements = &*layout.placements[file_index];
            for (section_index, section) in object.sections.iter().enumerate() {
                let placement = &placements[section_index];
                if placement.out_sec == DROPPED
                    || placement.out_sec == EH_FRAME_SEC
                    || placement.out_sec == MERGE_SEC
                    || section.sh_type == SHT_NOBITS
                    || section.sh_size == 0
                    || (!icf_folded.is_empty()
                        && icf_folded.contains(&InputSectionId::from_usize_unchecked(
                            file_index,
                            section_index,
                        )))
                {
                    continue;
                }
                let output_section = layout
                    .outsecs
                    .get(placement.out_sec.output_index())
                    .context("internal error: fresh copy job references missing output section")?;
                if output_section.is_nobits() || output_section.flags & SHF_COMPRESSED != 0 {
                    continue;
                }
                let section_id = InputSectionId::from_usize_unchecked(file_index, section_index);
                let size = object
                    .section_geometry(section_index)
                    .0
                    .checked_sub(layout.deletions.total(section_id))
                    .context("internal error: relaxed bytes exceed input section size")?;
                let section_relative_end = placement
                    .offset
                    .checked_add(size)
                    .context("internal error: fresh copy-job range overflows")?;
                if section_relative_end > output_section.size {
                    bail!("internal error: fresh copy job extends outside its output section");
                }
                let end = output_section
                    .offset
                    .checked_add(section_relative_end)
                    .context("internal error: fresh copy-job output range overflows")?;
                if end > output_len {
                    bail!("internal error: fresh copy job extends past the output image");
                }
                output_section
                    .addr
                    .checked_add(placement.offset)
                    .context("internal error: fresh copy-job address overflows")?;
            }
            Ok(())
        })
}

fn should_overlap_merge(
    groups: &[MergeWriteGroup],
    mode: crate::CopyMode,
    output_len: usize,
) -> bool {
    let retained_writes = groups.iter().map(|group| group.writes.len()).sum::<usize>();
    let large = !mode.reused
        && mode.prepared_covers_output
        && mode.retained_merge_bytes >= MERGE_OVERLAP_MIN_BYTES;
    let fragmented = !mode.reused && output_len <= 64 << 20 && retained_writes >= 100_000;
    large || fragmented
}

fn run_fresh(
    cache_ref: cache::CacheRef<'_>,
    writer: &JobWriter<'_, '_>,
    merge: MergeWriter<'_>,
    overlap_merge: bool,
) {
    let run = || {
        let record = cache_ref.is_some();
        let run_file = |file_index: usize, object: FileRef<'_>| {
            let mut file_jobs = Vec::new();
            for (section_index, section) in object.sections.iter().enumerate() {
                let placement = &writer.layout.placements[file_index][section_index];
                if placement.out_sec == DROPPED
                    || placement.out_sec == EH_FRAME_SEC
                    || placement.out_sec == MERGE_SEC
                    || section.sh_type == SHT_NOBITS
                    || section.sh_size == 0
                    || (!writer.icf_folded.is_empty()
                        && writer
                            .icf_folded
                            .contains(&InputSectionId::from_usize_unchecked(
                                file_index,
                                section_index,
                            )))
                {
                    continue;
                }
                let output_section = &writer.layout.outsecs[placement.out_sec.output_index()];
                if output_section.is_nobits() || output_section.flags & SHF_COMPRESSED != 0 {
                    continue;
                }
                let output_offset = output_section.offset + placement.offset;
                let size = object.section_geometry(section_index).0
                    - writer
                        .layout
                        .deletions
                        .total(InputSectionId::from_usize_unchecked(
                            file_index,
                            section_index,
                        ));
                let job = Job {
                    section: InputSectionId::from_usize_unchecked(file_index, section_index),
                    out_off: output_offset,
                    size,
                    addr: output_section.addr + placement.offset,
                };
                if record {
                    file_jobs.push((
                        SectionId::from_usize_unchecked(section_index),
                        output_offset,
                        size,
                    ));
                }
                writer.run(&job, None);
            }
            if record && !file_jobs.is_empty() {
                cache::record_jobs(cache_ref, object.name, file_jobs);
            }
        };
        let heavy = (writer.files.len() >= 64)
            .then(|| {
                writer
                    .files
                    .iter()
                    .enumerate()
                    .max_by_key(|(_, object)| object.data.len())
                    .expect("nonempty input set")
            })
            .filter(|(_, object)| object.data.len() >= 2 << 20);
        if let Some((heavy_index, &heavy_object)) = heavy {
            let (before, from_heavy) = writer.files.split_at(heavy_index);
            let after = &from_heavy[1..];
            rayon::join(
                || run_file(heavy_index, heavy_object),
                || {
                    rayon::join(
                        || {
                            before
                                .par_iter()
                                .enumerate()
                                .for_each(|(index, &object)| run_file(index, object));
                        },
                        || {
                            after.par_iter().enumerate().for_each(|(index, &object)| {
                                run_file(heavy_index + 1 + index, object);
                            });
                        },
                    );
                },
            );
        } else {
            writer
                .files
                .par_iter()
                .enumerate()
                .for_each(|(index, &object)| run_file(index, object));
        }
    };
    if overlap_merge {
        rayon::join(run, || merge.write(true));
    } else {
        run();
    }
}
