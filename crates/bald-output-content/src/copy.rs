use std::sync::Mutex;

use anyhow::{Result, bail};
use bald_elf::{SHF_ALLOC, SHF_COMPRESSED, SHT_NOBITS};
use bald_input_cache_state as cache;
use bald_input_types::FileRef;
use bald_layout_merge_types::{MergeWrite, MergeWriteGroup, OutputSection};
use bald_layout_types::{DROPPED, EH_FRAME_SEC, MERGE_SEC};
use bald_output_apply::apply_relocations;
use bald_output_apply_types::{Job, RelocationLayout};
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
    icf_folded: &'a rustc_hash::FxHashSet<(u32, u32)>,
    error: &'a Mutex<Option<anyhow::Error>>,
    output: SharedMut<'a, u8>,
}

impl JobWriter<'_, '_> {
    fn run(&self, job: &Job, gap: Option<(u32, u32)>) {
        if let Some((lead, trail)) = gap {
            let start = job.out_off as usize;
            let end = (job.out_off + job.size) as usize;
            // SAFETY: validated jobs and their recorded gaps form disjoint,
            // in-bounds ranges, and this worker owns this job.
            unsafe {
                if lead > 0 {
                    self.output.range(start - lead as usize..start).fill(0);
                }
                if trail > 0 {
                    self.output.range(end..end + trail as usize).fill(0);
                }
            }
        }
        let start = job.out_off as usize;
        // SAFETY: `validate_jobs` proved the jobs are in bounds and disjoint;
        // the parallel iterator assigns this job to one worker.
        let destination = unsafe { self.output.range(start..start + job.size as usize) };
        let result = (|| -> Result<()> {
            let object = &self.files[job.file as usize];
            let section_index = job.shndx as usize;
            let source = object.section_bytes(section_index)?;
            copy_bytes(
                destination,
                &self.layout.deletions.relaxed(job.file, job.shndx, source),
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
            let output_section = &self.outsecs[group.outsec as usize];
            if output_section.flags & SHF_COMPRESSED != 0 {
                return;
            }
            let base = output_section.offset as usize;
            let write_chunk = |writes: &[MergeWrite]| {
                for write in writes {
                    let start = base + write.out_off as usize;
                    // SAFETY: dedup assigned each retained merge write a
                    // distinct in-bounds fragment range.
                    let destination =
                        unsafe { self.output.range(start..start + write.len as usize) };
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
                let first_byte = base + first.out_off as usize;
                let end_byte = base + last.out_off as usize + last.len as usize;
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
    spans: &'a [(u32, u32, u32)],
    writer: &'writer JobWriter<'a, 'link>,
    merge: MergeWriter<'a>,
}

impl OrderedCopy<'_, '_, '_> {
    fn run(self, chunk_bytes: u64, overlap_merge: bool) {
        let mut pieces = Vec::<(usize, usize, usize)>::new();
        let mut span_piece_counts = Vec::with_capacity(self.spans.len());
        for (span_index, &(_, start, len)) in self.spans.iter().enumerate() {
            let end = start as usize + len as usize;
            let mut first = start as usize;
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
        let first_byte = self.jobs[start].out_off as usize;
        let end_byte = (self.jobs[end - 1].out_off + self.jobs[end - 1].size) as usize;
        let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
        let end_chunk = (end_byte / DIGEST_CHUNK).min(digest.boundary_chunk);
        hash_and_discard_chunks(
            self.merge.output.as_mut_ptr() as usize,
            first_chunk,
            end_chunk,
            digest.early_partials,
        );
        if self.merge.outsecs[self.spans[span_index].0 as usize].flags & SHF_ALLOC != 0
            || pieces_left[span_index].fetch_sub(1, std::sync::atomic::Ordering::AcqRel) != 1
        {
            return;
        }
        let (output_section, _, _) = self.spans[span_index];
        let output_section = &self.merge.outsecs[output_section as usize];
        let first_chunk = (output_section.offset as usize)
            .div_ceil(DIGEST_CHUNK)
            .max(1);
        let end_chunk = ((output_section.offset + output_section.size) as usize / DIGEST_CHUNK)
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
    validate_jobs(request.plan.jobs, output_len)?;
    let overlap_merge = should_overlap_merge(
        &request.inputs.layout.merge_writes,
        request.mode,
        output_len,
    );
    let layout = request.inputs.layout;
    let writer = JobWriter {
        files: request.inputs.files,
        resolution: request.inputs.resolution,
        layout: RelocationLayout::from_layout(layout),
        icf_folded: &layout.icf_folded,
        error: copy_error,
        output,
    };
    let merge = MergeWriter {
        groups: &request.inputs.layout.merge_writes,
        outsecs: &request.inputs.layout.outsecs,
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
            bald_output_code_fill::CodeFillLayout {
                arch: request.inputs.layout.arch,
                outsecs: &request.inputs.layout.outsecs,
                placements: &request.inputs.layout.placements,
                deletions: &request.inputs.layout.deletions,
                veneers: &request.inputs.layout.veneers,
            },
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

fn validate_jobs(jobs: &[Job], output_len: usize) -> Result<()> {
    let mut consumed = 0u64;
    for job in jobs {
        let Some(end) = job.out_off.checked_add(job.size) else {
            bail!("internal error: overlapping output ranges");
        };
        if job.out_off < consumed || end > output_len as u64 {
            bail!("internal error: overlapping output ranges");
        }
        consumed = end;
    }
    Ok(())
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
                            .contains(&(file_index as u32, section_index as u32)))
                {
                    continue;
                }
                let output_section = &writer.layout.outsecs[placement.out_sec as usize];
                if output_section.is_nobits() || output_section.flags & SHF_COMPRESSED != 0 {
                    continue;
                }
                let output_offset = output_section.offset + placement.offset;
                let size = object.section_geometry(section_index).0
                    - writer
                        .layout
                        .deletions
                        .total(file_index as u32, section_index as u32);
                let job = Job {
                    file: file_index as u32,
                    shndx: section_index as u32,
                    out_off: output_offset,
                    size,
                    addr: output_section.addr + placement.offset,
                };
                if record {
                    file_jobs.push((section_index as u32, output_offset, size));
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
