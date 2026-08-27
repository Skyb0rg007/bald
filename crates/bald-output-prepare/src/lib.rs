//! Output-file opening, copy planning, mapping, and page preparation.

use anyhow::{Context, Result};
use memmap2::MmapMut;
use rayon::prelude::*;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::Path;

use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_output_apply_types::Job;
use bald_output_build::{JobLayout, build_jobs};
use bald_output_io::{DeferredUnlinks, LayoutPrepopulate, open_output};

const POPULATE_AVAILABLE: bool = cfg!(target_os = "linux");

#[inline]
fn populate_write(_addr: *mut libc::c_void, _len: usize) {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::madvise(_addr, _len, libc::MADV_POPULATE_WRITE);
    }
}

pub struct OpenPlanRequest<'a, 'link> {
    pub storage: &'link LinkStorage,
    pub deferred_unlinks: &'a DeferredUnlinks,
    pub cache: bald_input_cache_state::CacheRef<'link>,
    pub path: &'a Path,
    pub files: &'a [FileRef<'link>],
    pub layout: &'a Layout<'link>,
    pub prepared_output: Option<LayoutPrepopulate>,
    pub ordered_chunk_bytes: Option<u64>,
    pub streaming_write: bool,
    pub giant_write: bool,
}

pub struct OpenPlan {
    pub output: Result<OpenedOutput>,
    pub jobs: Vec<Job>,
    pub spans: Vec<(u32, u32, u32)>,
    pub job_gaps: Vec<(u32, u32)>,
    pub upfront: Vec<(u64, u64)>,
}

/// Successfully opened output and the mapping state that belongs to that
/// exact open route. A failed prepared mapping can no longer be paired with a
/// separately successful file result by accident.
pub struct OpenedOutput {
    pub file: std::fs::File,
    pub reused: bool,
    pub prepared_map: Option<MmapMut>,
}

pub fn open_and_plan(request: OpenPlanRequest<'_, '_>) -> OpenPlan {
    let OpenPlanRequest {
        deferred_unlinks,
        storage,
        cache,
        path,
        files,
        layout,
        prepared_output,
        ordered_chunk_bytes,
        streaming_write,
        giant_write,
    } = request;
    let output = match prepared_output {
        Some(prepared) => match prepared.finish() {
            Ok((file, map)) => Ok(OpenedOutput {
                file,
                reused: false,
                prepared_map: Some(map),
            }),
            Err(error) => Err(error),
        },
        None => open_output(path, deferred_unlinks).map(|(file, reused)| OpenedOutput {
            file,
            reused,
            prepared_map: None,
        }),
    };
    let reused = output.as_ref().is_ok_and(|output| output.reused);
    let (mut jobs, spans) = if reused || ordered_chunk_bytes.is_some() {
        build_jobs(
            storage,
            cache,
            files,
            JobLayout {
                outsecs: &layout.outsecs,
                placements: &layout.placements,
                icf_folded: &layout.icf_folded,
                deletions: &layout.deletions,
            },
            true,
            streaming_write && !giant_write,
        )
    } else {
        (Vec::new(), Vec::new())
    };
    let mut job_gaps = Vec::with_capacity(jobs.len());
    for &(section, start, len) in &spans {
        let section_jobs = &mut jobs[start as usize..(start + len) as usize];
        if section_jobs
            .windows(2)
            .any(|pair| pair[0].out_off > pair[1].out_off)
        {
            section_jobs.sort_unstable_by_key(|job| job.out_off);
        }
        if reused {
            let output = &layout.outsecs[section as usize];
            let mut previous_end = output.offset;
            for job in section_jobs.iter() {
                job_gaps.push(((job.out_off - previous_end) as u32, 0));
                previous_end = job.out_off + job.size;
            }
            if let Some(last) = job_gaps.last_mut() {
                last.1 = (output.offset + output.size - previous_end) as u32;
            }
        }
    }
    let mut upfront = Vec::new();
    if reused {
        let mut cursor = 0;
        for &(section, _, _) in &spans {
            let output = &layout.outsecs[section as usize];
            if output.offset > cursor {
                upfront.push((cursor, output.offset));
            }
            cursor = cursor.max(output.offset + output.size);
        }
        if layout.file_data_end > cursor {
            upfront.push((cursor, layout.file_data_end));
        }
    }
    OpenPlan {
        output,
        jobs,
        spans,
        job_gaps,
        upfront,
    }
}

pub struct MapRequest<'a> {
    pub path: &'a Path,
    pub file: &'a std::fs::File,
    pub prepared_map: Option<MmapMut>,
    pub total_size: u64,
    pub symtab_off: u64,
    pub reused: bool,
    pub streaming_write: bool,
    pub upfront: &'a [(u64, u64)],
}

pub struct Population {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl Population {
    pub fn stop(self) -> Result<()> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle {
            handle
                .join()
                .map_err(|_| anyhow::anyhow!("output population worker panicked"))?;
        }
        Ok(())
    }
}

pub struct MappedOutput {
    pub map: MmapMut,
    pub prepared_covers_output: bool,
    pub population: Population,
}

pub fn map_output(request: MapRequest<'_>) -> Result<MappedOutput> {
    let MapRequest {
        path,
        file,
        prepared_map,
        total_size,
        symtab_off,
        reused,
        streaming_write,
        upfront,
    } = request;
    let prepared_covers_output = prepared_map
        .as_ref()
        .is_some_and(|map| map.len() >= total_size as usize);

    #[cfg(target_os = "linux")]
    const LATE_FALLOCATE_MIN_BYTES: u64 = 128 << 20;
    #[cfg(target_os = "linux")]
    if !reused && !prepared_covers_output && total_size >= LATE_FALLOCATE_MIN_BYTES {
        unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, total_size as libc::off_t) };
    }

    let mut map = match prepared_map {
        Some(map) if prepared_covers_output => map,
        Some(map) => {
            drop(map);
            unsafe { MmapMut::map_mut(file) }
                .with_context(|| format!("cannot mmap output file {}", path.display()))?
        }
        None => unsafe { MmapMut::map_mut(file) }
            .with_context(|| format!("cannot mmap output file {}", path.display()))?,
    };
    #[cfg(target_os = "linux")]
    if streaming_write {
        unsafe {
            libc::madvise(
                map.as_mut_ptr().cast::<libc::c_void>(),
                map.len(),
                libc::MADV_HUGEPAGE,
            );
            libc::madvise(
                map.as_mut_ptr().cast::<libc::c_void>(),
                map.len(),
                libc::MADV_RANDOM,
            );
        }
    }

    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let populate = POPULATE_AVAILABLE && !streaming_write;
    let handle = populate.then(|| {
        let base = map.as_mut_ptr() as usize;
        let len = total_size as usize;
        let content_len = symtab_off as usize;
        let stop = stop.clone();
        std::thread::spawn(move || {
            const POP_CHUNK: usize = 2 << 20;
            let run = |from: usize, to: usize| {
                let mut offset = from;
                while offset < to {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return false;
                    }
                    let len = POP_CHUNK.min(to - offset);
                    populate_write((base + offset) as *mut _, len);
                    offset += len;
                }
                true
            };
            let page_floor = content_len & !4095;
            if run(page_floor, len) {
                run(0, page_floor);
            }
        })
    });

    if reused {
        const ZERO_CHUNK: u64 = 2 << 20;
        let pieces: Vec<(u64, u64)> = upfront
            .iter()
            .flat_map(|&(start, end)| {
                (start..end)
                    .step_by(ZERO_CHUNK as usize)
                    .map(move |offset| (offset, (offset + ZERO_CHUNK).min(end)))
            })
            .collect();
        let output = bald_parallel_write::SharedMut::new(&mut map);
        pieces.par_iter().for_each(|&(start, end)| {
            // SAFETY: `pieces` partitions the selected upfront ranges into
            // disjoint, in-bounds chunks.
            unsafe { output.range(start as usize..end as usize).fill(0) };
        });
    }

    Ok(MappedOutput {
        map,
        prepared_covers_output,
        population: Population { stop, handle },
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn population_reports_worker_panics() {
        let population = Population {
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            handle: Some(std::thread::spawn(|| panic!("population failed"))),
        };

        assert_eq!(
            population.stop().unwrap_err().to_string(),
            "output population worker panicked"
        );
    }
}
