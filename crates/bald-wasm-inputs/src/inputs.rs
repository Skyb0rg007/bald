use crate::{Options, object::*};
use anyhow::{Context, Result};

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
pub use crate::definitions::Definitions;

pub enum ArchivePool {
    Scoped(rayon::ThreadPool),
    Process(bald_process_lifetime::ProcessLifetime<rayon::ThreadPool>),
}

// WebAssembly's metadata and per-function phases repay eight workers before
// the native linker's eight-MiB transition. Keep placement from the shared
// builder and limit this refinement to automatic medium-size batches with
// at most 128 inputs, whose original budget is at most eight workers.
impl ArchivePool {
    pub fn new(opts: &Options, environment: bald_env::WorkerConfig, bytes: usize) -> Result<Self> {
        Self::with_storage(opts, environment, bytes, None, 0)
    }

    pub fn with_storage(
        opts: &Options,
        environment: bald_env::WorkerConfig,
        bytes: usize,
        storage: Option<&bald_input_storage::LinkStorage>,
        direct_files: usize,
    ) -> Result<Self> {
        let builder = bald_pool::sized_builder(
            environment,
            opts.threads,
            opts.inputs.len(),
            Some(bytes as u64),
            false,
            false,
        );
        let automatic = bald_pool::allows_automatic_route(environment, opts.threads);
        let builder = if automatic
            && opts.inputs.len() <= 128
            && (4 * 1024 * 1024..8 * 1024 * 1024).contains(&bytes)
        {
            // The shared builder has already applied affinity. Query capacity
            // inside that mask, and never override explicit CLI/environment widths.
            builder.num_threads(bald_pool::threads(environment, None).clamp(1, 8))
        } else {
            builder
        };
        let workers = builder.get_num_threads();
        // A small all-direct batch with at most one input per four workers
        // leaves most lanes idle between phases. Reuse the shared short search
        // policy; archives retain their response window for later extraction.
        let short_search = workers <= 32
            || bald_pool::short_direct_search(
                direct_files != 0 && direct_files <= workers / 4,
                Some(bytes as u64),
                workers,
            );
        // Avoid pinning the epoch just to discover an empty victim queue,
        // including in the existing short-search path for narrow Wasm pools.
        let builder = builder
            .short_idle_search(short_search)
            .skip_empty_stealers(true);
        let seed = storage.and_then(|storage| {
            let capacity = builder.get_num_threads();
            // Automatic sizing may choose fewer workers than the configured
            // budget. Keep its compact storage, reserving only actual lanes.
            (bald_pool::threads(environment, opts.threads) >= 8)
                .then(|| bald_input_storage::CompactArenaSeed::reserve(storage.clone(), capacity))
                .flatten()
        });
        let process = opts.lto_worker.process_lifetime && rayon::current_thread_index().is_none();
        let pool = bald_pool::build_seeded(builder, seed, process, bald_pool::StartupWait::Park)?;
        if process {
            Ok(Self::Process(bald_process_lifetime::ProcessLifetime::new(
                pool,
            )))
        } else {
            Ok(Self::Scoped(pool))
        }
    }
}

impl std::ops::Deref for ArchivePool {
    type Target = rayon::ThreadPool;

    fn deref(&self) -> &Self::Target {
        match self {
            Self::Scoped(pool) => pool,
            Self::Process(pool) => pool.value(),
        }
    }
}

pub const PARSE_MIN_BYTES: usize = 256 * 1024;

#[cfg(test)]
mod archive_pool_tests {
    #[test]
    fn serial_archive_expansion_keeps_parallel_identities_and_first_error() {
        let storage = bald_input_storage::LinkStorage::default();
        let context = bald_input_load::InputContext::new(
            &storage,
            bald_input_cache_state::CacheHandles::new(None).recorder(),
            false,
            false,
            None,
        );
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(8)
            .build()
            .unwrap();
        let mut bytes = bald_input_archive::ARCHIVE_MAGIC.to_vec();
        let mut offsets = Vec::new();
        for index in 0..80u8 {
            offsets.push(bytes.len());
            let header = format!(
                "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                "same.o/", 0, 0, 0, "100644", 3
            );
            assert_eq!(header.len(), 60);
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(&[index, 0, 1, b'\n']);
        }
        let parallel = pool
            .install(|| {
                bald_input_archive::parse_archive_with_unique_names(
                    &context,
                    "members.a",
                    &bytes,
                    false,
                )
            })
            .unwrap();
        let serial = bald_input_archive::parse_archive_with_unique_names_serial(
            &context,
            "members.a",
            &bytes,
            false,
        )
        .unwrap();
        assert_eq!(serial.len(), 80);
        for (index, (serial, parallel)) in serial.iter().zip(&parallel).enumerate() {
            assert_eq!(serial.name, parallel.name);
            assert_eq!(serial.data, parallel.data);
            assert_eq!(serial.data[0], index as u8);
            assert!(serial.name.contains(&format!("at {}:", offsets[index])));
        }
        let mut damaged = bytes.clone();
        for index in [1, 70] {
            damaged[offsets[index] + 58] = b'!';
        }
        let parallel = pool
            .install(|| {
                bald_input_archive::parse_archive_with_unique_names(
                    &context,
                    "members.a",
                    &damaged,
                    false,
                )
            })
            .err()
            .unwrap()
            .to_string();
        let serial = bald_input_archive::parse_archive_with_unique_names_serial(
            &context,
            "members.a",
            &damaged,
            false,
        )
        .err()
        .unwrap()
        .to_string();
        assert_eq!(serial, parallel);
        assert!(serial.contains(&format!("offset {}", offsets[1])));
    }
}

/// Consecutive eager native inputs can be parsed independently. Drain at input
/// kind boundaries so archives, stubs, LTO and diagnostics retain their order.
#[derive(Default)]
pub struct EagerInputs<'a>(pub Vec<(String, &'a [u8])>);

impl<'a> EagerInputs<'a> {
    pub fn substantial(&self) -> bool {
        self.0.len() > 1
            && self.0.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() >= PARSE_MIN_BYTES
    }

    pub fn parse(
        &mut self,
        opts: &Options,
        environment: bald_env::WorkerConfig,
        pool: &mut Option<ArchivePool>,
    ) -> Result<Vec<Object<'a>>> {
        let bytes: usize = self.0.iter().map(|(_, bytes)| bytes.len()).sum();
        // Do not start workers for one object or a small startup-bound link.
        let parallel = self.0.len() > 1
            && bytes >= PARSE_MIN_BYTES
            && bald_pool::threads(environment, opts.threads) > 1;
        if parallel && pool.is_none() {
            *pool = Some(ArchivePool::with_storage(
                opts,
                environment,
                bytes,
                None,
                if self.0.len() == opts.inputs.len() {
                    self.0.len()
                } else {
                    0
                },
            )?);
        }
        self.parse_in_pool(opts, pool.as_deref().filter(|_| parallel))
    }

    pub fn parse_in_pool(
        &mut self,
        opts: &Options,
        pool: Option<&rayon::ThreadPool>,
    ) -> Result<Vec<Object<'a>>> {
        use rayon::prelude::*;
        if let Some(pool) = pool.filter(|pool| pool.current_num_threads() > 1) {
            // Collect Results, not Result<Vec<_>>: parallel short-circuiting
            // would make the reported first malformed input nondeterministic.
            let parsed: Vec<_> = if self.0.len() <= pool.current_num_threads().saturating_mul(4) {
                // Bounded batches can give every object its own task. Start
                // larger inputs first, while writing results to input-order
                // slots so diagnostics and publication keep their old order.
                let mut slots = Vec::with_capacity(self.0.len());
                slots.resize_with(self.0.len(), || None);
                let mut jobs: Vec<_> = std::mem::take(&mut self.0)
                    .into_iter()
                    .zip(slots.iter_mut())
                    .collect();
                jobs.sort_unstable_by_key(|((_, bytes), _)| std::cmp::Reverse(bytes.len()));
                pool.install(|| {
                    jobs.into_par_iter()
                        .with_max_len(1)
                        .for_each(|((name, bytes), slot)| {
                            *slot = Some(
                                crate::parse::parse_for_link(opts, name.clone(), bytes)
                                    .with_context(|| name),
                            );
                        });
                });
                slots
                    .into_iter()
                    .map(|slot| slot.expect("completed parse task"))
                    .collect()
            } else {
                pool.install(|| {
                    std::mem::take(&mut self.0)
                        .into_par_iter()
                        .map(|(name, bytes)| {
                            crate::parse::parse_for_link(opts, name.clone(), bytes)
                                .with_context(|| name)
                        })
                        .collect()
                })
            };
            parsed
                .into_iter()
                .map(|object| {
                    let object = object?;
                    crate::reports::parsed(opts, &object);
                    Ok(object)
                })
                .collect()
        } else {
            self.0
                .drain(..)
                .map(|(name, bytes)| {
                    crate::reports::parse(opts, name.clone(), bytes).with_context(|| name)
                })
                .collect()
        }
    }
}

#[derive(Default)]
pub struct LazyInputs<'a>(pub Vec<(&'a str, &'a [u8])>);

impl<'a> LazyInputs<'a> {
    pub fn parse(
        &mut self,
        lazy: &mut Vec<crate::archive::Lazy<'a>>,
        pool: Option<&rayon::ThreadPool>,
    ) -> Result<()> {
        if self.0.is_empty() {
            return Ok(());
        }
        let parse =
            |(name, bytes)| crate::archive::Lazy::new(name, bytes).with_context(|| name.to_owned());
        let parsed = if let Some(pool) = pool.filter(|pool| {
            pool.current_num_threads() > 1
                && self.0.len() > 1
                && self.0.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() >= PARSE_MIN_BYTES
        }) {
            use rayon::prelude::*;
            // Archive members vary widely in size. Count-based chunks can
            // strand several large Rust objects on one worker while others
            // finish tiny runtime members. Keep ordered, byte-balanced groups.
            let jobs = pool
                .current_num_threads()
                .saturating_mul(4)
                .min(self.0.len());
            let bytes: usize = self.0.iter().map(|(_, bytes)| bytes.len()).sum();
            let target = bytes.div_ceil(jobs);
            let mut groups = Vec::with_capacity(jobs);
            let mut start = 0;
            let mut size = 0;
            for (index, (_, bytes)) in self.0.iter().enumerate() {
                size += bytes.len();
                if size >= target && groups.len() + 1 < jobs {
                    groups.push(&self.0[start..index + 1]);
                    start = index + 1;
                    size = 0;
                }
            }
            if start < self.0.len() {
                groups.push(&self.0[start..]);
            }
            let parts: Vec<_> = pool.install(|| {
                groups
                    .into_par_iter()
                    .map(|group| group.iter().copied().map(parse).collect::<Result<Vec<_>>>())
                    .collect()
            });
            let mut parsed = Vec::with_capacity(self.0.len());
            for part in parts {
                parsed.extend(part?);
            }
            self.0.clear();
            parsed
        } else {
            self.0.drain(..).map(parse).collect::<Result<Vec<_>>>()?
        };
        lazy.extend(parsed);
        Ok(())
    }
}

// While collecting native archives, queued eager inputs always precede the
// queued lazy metadata. Parse those independent batches on the same bounded
// pool, then consume errors and reports in their original input order.
pub fn parse_native_inputs<'a>(
    eager: &mut EagerInputs<'a>,
    pending_lazy: &mut LazyInputs<'a>,
    objects: &mut Vec<Object<'a>>,
    lazy: &mut Vec<crate::archive::Lazy<'a>>,
    opts: &Options,
    environment: bald_env::WorkerConfig,
    pool: &mut Option<ArchivePool>,
) -> Result<()> {
    // A single substantial member also needs the later emission/validation
    // budget, even though its input parsing cannot fan out.
    if pool.is_none() && !pending_lazy.0.is_empty() {
        let bytes = pending_lazy
            .0
            .iter()
            .map(|(_, bytes)| bytes.len())
            .sum::<usize>();
        if bytes >= PARSE_MIN_BYTES && bald_pool::threads(environment, opts.threads) > 1 {
            *pool = Some(ArchivePool::new(opts, environment, bytes)?);
        }
    }
    if let Some(workers) = pool.as_deref().filter(|workers| {
        workers.current_num_threads() > 1 && eager.substantial() && !pending_lazy.0.is_empty()
    }) {
        let (eager_result, lazy_result) = workers.install(|| {
            rayon::join(
                || eager.parse_in_pool(opts, Some(workers)),
                || pending_lazy.parse(lazy, Some(workers)),
            )
        });
        objects.extend(eager_result?);
        lazy_result?;
    } else {
        objects.extend(eager.parse(opts, environment, pool)?);
        pending_lazy.parse(lazy, pool.as_deref())?;
    }
    Ok(())
}
