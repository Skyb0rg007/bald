use std::sync::Mutex;

use anyhow::{Result, bail};
use bald_elf::{SHF_ALLOC, SHF_COMPRESSED, SHT_NOBITS};
use bald_input_cache_state as cache;
use bald_input_types::FileRef;
use bald_layout_merge_types::MergeWrite;
use bald_layout_types::{DROPPED, EH_FRAME_SEC, Layout, MERGE_SEC};
use bald_output_apply::apply_relocations;
use bald_output_apply_types::Job;
use bald_output_io::copy_bytes;
use bald_output_patch::{DIGEST_CHUNK, DigestPartial};
use bald_resolve_types::Resolution;
use rayon::prelude::*;

use crate::digest::{hash_and_discard_chunks, hash_missing_chunks};

const MERGE_OVERLAP_MIN_BYTES: u64 = 40 << 20;

pub(super) struct CopyContext<'a> {
    pub cache: cache::CacheRef<'a>,
    pub files: &'a [FileRef],
    pub resolution: &'a Resolution,
    pub layout: &'a Layout,
    pub jobs: &'a [Job],
    pub spans: &'a [(u32, u32, u32)],
    pub job_gaps: &'a [(u32, u32)],
    pub reused: bool,
    pub prepared_covers_output: bool,
    pub retained_merge_bytes: u64,
    pub ordered_chunk_bytes: Option<u64>,
    pub early_digest_discard: bool,
    pub boundary_chunk: usize,
    pub early_partials: &'a [Mutex<Option<DigestPartial>>],
    pub copy_err: &'a Mutex<Option<anyhow::Error>>,
    pub out_base: usize,
    pub out_len: usize,
}

impl CopyContext<'_> {
    pub(super) fn run(&self) -> Result<bool> {
        self.validate_jobs()?;
        let overlap_merge = self.should_overlap_merge();
        if self.reused {
            self.jobs
                .par_iter()
                .enumerate()
                .for_each(|(index, job)| self.run_job(job, self.job_gaps.get(index).copied()));
        } else if let Some(chunk_bytes) = self.ordered_chunk_bytes {
            self.run_ordered(chunk_bytes, overlap_merge);
        } else {
            self.run_fresh(overlap_merge);
        }
        if self.reused {
            let out =
                unsafe { std::slice::from_raw_parts_mut(self.out_base as *mut u8, self.out_len) };
            bald_output_code_fill::write_code_fill(out, self.files, self.layout);
        }
        Ok(overlap_merge)
    }

    fn validate_jobs(&self) -> Result<()> {
        let mut consumed = 0u64;
        for job in self.jobs {
            let Some(end) = job.out_off.checked_add(job.size) else {
                bail!("internal error: overlapping output ranges");
            };
            if job.out_off < consumed || end > self.out_len as u64 {
                bail!("internal error: overlapping output ranges");
            }
            consumed = end;
        }
        Ok(())
    }

    fn should_overlap_merge(&self) -> bool {
        let retained_writes = self
            .layout
            .merge_writes
            .iter()
            .map(|group| group.writes.len())
            .sum::<usize>();
        let large = !self.reused
            && self.prepared_covers_output
            && self.retained_merge_bytes >= MERGE_OVERLAP_MIN_BYTES;
        let fragmented = !self.reused && self.out_len <= 64 << 20 && retained_writes >= 100_000;
        large || fragmented
    }

    fn run_job(&self, job: &Job, gap: Option<(u32, u32)>) {
        if let Some((lead, trail)) = gap {
            unsafe {
                if lead > 0 {
                    std::ptr::write_bytes(
                        (self.out_base + job.out_off as usize - lead as usize) as *mut u8,
                        0,
                        lead as usize,
                    );
                }
                if trail > 0 {
                    std::ptr::write_bytes(
                        (self.out_base + (job.out_off + job.size) as usize) as *mut u8,
                        0,
                        trail as usize,
                    );
                }
            }
        }
        let dst = unsafe {
            std::slice::from_raw_parts_mut(
                (self.out_base + job.out_off as usize) as *mut u8,
                job.size as usize,
            )
        };
        let result = (|| -> Result<()> {
            let object = &self.files[job.file as usize];
            let shndx = job.shndx as usize;
            let source = object.section_bytes(shndx)?;
            copy_bytes(
                dst,
                &self
                    .layout
                    .deletions
                    .relaxed(job.file, shndx as u32, source),
            );
            apply_relocations(job, dst, object, self.resolution, self.layout, source)
        })();
        if let Err(error) = result {
            *self
                .copy_err
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(error);
        }
    }

    pub(super) fn write_retained_merge(&self, split: bool) {
        let split_chunk = split.then_some(4096usize);
        self.layout.merge_writes.par_iter().for_each(|group| {
            let output_section = &self.layout.outsecs[group.outsec as usize];
            if output_section.flags & SHF_COMPRESSED != 0 {
                return;
            }
            let base = output_section.offset as usize;
            let write_chunk = |writes: &[MergeWrite]| {
                for write in writes {
                    let destination = base + write.out_off as usize;
                    let destination = unsafe {
                        std::slice::from_raw_parts_mut(
                            (self.out_base + destination) as *mut u8,
                            write.len as usize,
                        )
                    };
                    copy_bytes(destination, write.bytes());
                }
            };
            if let Some(chunk) = split_chunk.filter(|&size| group.writes.len() > size * 2) {
                group.writes.par_chunks(chunk).for_each(write_chunk);
            } else {
                write_chunk(&group.writes);
            }
            if self.early_digest_discard {
                let first = &group.writes[0];
                let last = group.writes.last().expect("merge write group is nonempty");
                let first_byte = base + first.out_off as usize;
                let end_byte = base + last.out_off as usize + last.len as usize;
                let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
                let end_chunk = (end_byte / DIGEST_CHUNK).min(self.boundary_chunk);
                hash_and_discard_chunks(self.out_base, first_chunk, end_chunk, self.early_partials);
            }
        });
    }

    fn run_ordered(&self, chunk_bytes: u64, overlap_merge: bool) {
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
                    self.run_job(job, None);
                }
                if self.early_digest_discard {
                    self.digest_ordered_piece(span_index, start, end, &pieces_left);
                }
            });
        };
        if overlap_merge {
            rayon::join(run, || self.write_retained_merge(true));
        } else {
            run();
        }
    }

    fn digest_ordered_piece(
        &self,
        span_index: usize,
        start: usize,
        end: usize,
        pieces_left: &[std::sync::atomic::AtomicUsize],
    ) {
        let first_byte = self.jobs[start].out_off as usize;
        let end_byte = (self.jobs[end - 1].out_off + self.jobs[end - 1].size) as usize;
        let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
        let end_chunk = (end_byte / DIGEST_CHUNK).min(self.boundary_chunk);
        hash_and_discard_chunks(self.out_base, first_chunk, end_chunk, self.early_partials);
        if self.layout.outsecs[self.spans[span_index].0 as usize].flags & SHF_ALLOC != 0
            || pieces_left[span_index].fetch_sub(1, std::sync::atomic::Ordering::AcqRel) != 1
        {
            return;
        }
        let (output_section, _, _) = self.spans[span_index];
        let output_section = &self.layout.outsecs[output_section as usize];
        let first_chunk = (output_section.offset as usize)
            .div_ceil(DIGEST_CHUNK)
            .max(1);
        let end_chunk = ((output_section.offset + output_section.size) as usize / DIGEST_CHUNK)
            .min(self.boundary_chunk);
        hash_missing_chunks(self.out_base, first_chunk, end_chunk, self.early_partials);
    }

    fn run_fresh(&self, overlap_merge: bool) {
        let run = || {
            let record = self.cache.is_some();
            let run_file = |file_index: usize, object: FileRef| {
                let mut file_jobs = Vec::new();
                for (shndx, section) in object.sections.iter().enumerate() {
                    let placement = &self.layout.placements[file_index][shndx];
                    if placement.out_sec == DROPPED
                        || placement.out_sec == EH_FRAME_SEC
                        || placement.out_sec == MERGE_SEC
                        || section.sh_type == SHT_NOBITS
                        || section.sh_size == 0
                        || (!self.layout.icf_folded.is_empty()
                            && self
                                .layout
                                .icf_folded
                                .contains(&(file_index as u32, shndx as u32)))
                    {
                        continue;
                    }
                    let output_section = &self.layout.outsecs[placement.out_sec as usize];
                    if output_section.is_nobits() || output_section.flags & SHF_COMPRESSED != 0 {
                        continue;
                    }
                    let out_off = output_section.offset + placement.offset;
                    let size = object.section_geometry(shndx).0
                        - self.layout.deletions.total(file_index as u32, shndx as u32);
                    let job = Job {
                        file: file_index as u32,
                        shndx: shndx as u32,
                        out_off,
                        size,
                        addr: output_section.addr + placement.offset,
                    };
                    if record {
                        file_jobs.push((shndx as u32, out_off, size));
                    }
                    self.run_job(&job, None);
                }
                if record && !file_jobs.is_empty() {
                    cache::record_jobs(self.cache, object.name, file_jobs);
                }
            };
            let heavy = (self.files.len() >= 64)
                .then(|| {
                    self.files
                        .iter()
                        .enumerate()
                        .max_by_key(|(_, object)| object.data.len())
                        .expect("nonempty input set")
                })
                .filter(|(_, object)| object.data.len() >= 2 << 20);
            if let Some((heavy_index, &heavy_object)) = heavy {
                let (before, from_heavy) = self.files.split_at(heavy_index);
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
                self.files
                    .par_iter()
                    .enumerate()
                    .for_each(|(index, &object)| run_file(index, object));
            }
        };
        if overlap_merge {
            rayon::join(run, || self.write_retained_merge(true));
        } else {
            run();
        }
    }
}
