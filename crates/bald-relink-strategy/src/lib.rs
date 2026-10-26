//! Whole-invocation routing. Advice only selects cold computation; it can
//! never substitute for the relink cache's input/output correctness proofs.
use bald_args_types::Args;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_cache_state::{CacheCommit, CacheHandles};
use bald_input_format::InputFormat;
use bald_relink_cost::{Cost, ENCODED_LEN, History, work};
use std::io::{Read, Write};
use std::path::PathBuf;
use std::time::Instant;

struct Snapshot {
    wall: Instant,
    cpu: f64,
}
impl Snapshot {
    fn now() -> Self {
        Self {
            wall: Instant::now(),
            cpu: bald_timing::own_usage().cpu_seconds(),
        }
    }
    fn elapsed(&self) -> Cost {
        Cost {
            wall: self.wall.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64,
            cpu: ((bald_timing::own_usage().cpu_seconds() - self.cpu).max(0.0) * 1e9) as u64,
        }
    }
}

pub struct Strategy<'link> {
    cache: CacheCommit<'link>,
    path: Option<PathBuf>,
    history: Option<History>,
    started: Option<Snapshot>,
    execution: Cost,
    work: u64,
    cold: bool,
    fast: bool,
    previous_fast: bool,
}
impl<'link> Strategy<'link> {
    pub fn begin(cache: CacheCommit<'link>, args: &Args<'_>, format: InputFormat) -> Self {
        let mut strategy = Self {
            cache,
            path: None,
            history: None,
            started: None,
            execution: Cost::default(),
            work: 0,
            cold: false,
            fast: false,
            previous_fast: false,
        };
        // Preserve expensive transforms and unknown input classes. Small links
        // do not pay for an extra history read or metadata sweep.
        let Some(loaded) = cache.read().loaded() else {
            return strategy;
        };
        if format != InputFormat::Elf
            || !args.elf.linking.incremental
            || args.common.relocatable
            || args.common.chroot.is_some()
            || args.common.icf != Default::default()
            || args.elf.layout.gc_sections
            || args.elf.layout.compress_debug != Default::default()
            || !args.elf.layout.compress_rules.is_empty()
            || args.elf.script.script_sections.is_some()
            || args.elf.linking.plugin.is_some()
            || !args.elf.linking.plugins.is_empty()
            || !args.elf.optimization.remap_inputs.is_empty()
            || loaded.index.len() < 129
            || loaded.index.len() > 65536
        {
            return strategy;
        }
        let Some(path) = cache.cache_path() else {
            return strategy;
        };
        let mut name = path.as_os_str().to_os_string();
        name.push(".relink-policy");
        strategy.path = Some(PathBuf::from(name));
        strategy.previous_fast = loaded.recent_relink;
        // Repeated fast links pay no history I/O, census, or timing syscalls.
        if strategy.previous_fast {
            return strategy;
        }
        let Some(work) = cached_work(cache) else {
            strategy.path = None;
            return strategy;
        };
        strategy.work = work;
        strategy.started = Some(Snapshot::now());
        let fresh = fresh_history(cache);
        let mut history = read_history(strategy.path.as_ref().unwrap(), &fresh).unwrap_or(fresh);
        // Every skipped refresh is followed by a recovery link. No old-cache
        // timestamps can masquerade as the immediately preceding invocation.
        if !history.skipped
            && loaded.args_hash == history.arguments
            && history.skip_pays(work, history.probe_cost(work), 0)
        {
            let probe = Snapshot::now();
            let census = broad_resize(cache);
            let probe_cost = probe.elapsed();
            history.record_probe(work, probe_cost);
            if let Some(unchanged_work) = census
                && history.skip_pays(work, probe_cost, unchanged_work)
                && bald_input_cache_store::disown_output(cache).is_ok()
            {
                strategy.cold = true;
                if args.common.stats {
                    eprintln!(
                        "bald: relink strategy: cold execution; cache preparation deferred (measured payback policy)"
                    );
                    let refresh = history.refresh.scale(work, 1 << 20);
                    eprintln!(
                        "bald: relink payback: {} recent links, {} fast; estimated refresh {} wall ns, {} CPU ns; inspection {} wall ns, {} CPU ns",
                        history.samples,
                        history.outcomes.count_ones(),
                        refresh.wall,
                        refresh.cpu,
                        probe_cost.wall,
                        probe_cost.cpu
                    );
                }
            }
            // An unprofitable probe is not repeated on every following link.
            if !strategy.cold {
                history.cooldown = 8;
            }
        }
        strategy.history = Some(history);
        strategy
    }

    pub fn handles(&self, original: CacheHandles<'link>) -> CacheHandles<'link> {
        if self.cold {
            CacheHandles::new(None)
        } else {
            original
        }
    }

    /// Capture execution before publication and teardown. Failed links never
    /// train the model. After a long fast episode, discard old full-heavy odds.
    pub fn linked(&mut self, cache: CacheCommit<'_>) {
        self.fast = bald_input_cache_state::fast_relink_committed(cache.read());
        if self.path.is_none() || (self.previous_fast && self.fast) {
            return;
        }
        if self.previous_fast {
            self.history = Some(fresh_history(self.cache));
            self.work = cached_work(self.cache).unwrap_or(1);
        } else if let Some(started) = &self.started {
            self.execution = started.elapsed();
        }
    }

    /// Teardown remains off the caller's path in forked mode. Recording is
    /// disabled from before input expansion when cold execution was chosen.
    pub fn finish<'a>(
        &mut self,
        cache: CacheCommit<'a>,
        input: &bald_input_load::InputContext<'a>,
        direct_inputs: impl FnOnce() -> Vec<&'a str>,
        dependencies: Vec<PathBuf>,
        foreground: bool,
    ) -> Result<(), bald_cache_metadata_types::CacheInvariantError> {
        let measure = self.history.is_some();
        let refresh = measure.then(Snapshot::now);
        let direct_inputs = if bald_input_cache_state::needs_direct_inputs(cache) {
            direct_inputs()
        } else {
            Vec::new()
        };
        input.run_before_cache();
        let result = bald_input_cache_state::finish_recording(cache, direct_inputs);
        let result = match result {
            Ok(finalized) => {
                bald_input_cache_store::persist_best_effort(
                    finalized.with_dependency_order(dependencies),
                    foreground,
                );
                Ok(())
            }
            Err(error) => {
                bald_input_cache_store::disown_output_best_effort(cache);
                Err(error)
            }
        };
        bald_input_cache_store::finalize_output_best_effort(cache);
        input.run_deferred();
        result?;
        if let Some(history) = &mut self.history {
            if !self.previous_fast {
                history.observe(
                    self.work,
                    self.execution,
                    refresh.unwrap().elapsed(),
                    self.fast,
                    self.cold,
                );
            }
            if let Some(path) = &self.path {
                write_history(path, history);
            }
        }
        Ok(())
    }
}

fn fresh_history(cache: CacheCommit<'_>) -> History {
    History {
        executable: bald_input_cache_format::exe_identity(),
        arguments: bald_input_cache_state::args_identity(cache.read())
            .map_or(0, |args| args.args_hash()),
        ..History::default()
    }
}
fn read_history(path: &std::path::Path, scope: &History) -> Option<History> {
    let mut bytes = Vec::with_capacity(ENCODED_LEN + 1);
    std::fs::File::open(path)
        .ok()?
        .take((ENCODED_LEN + 1) as u64)
        .read_to_end(&mut bytes)
        .ok()?;
    History::decode(&bytes, scope.executable, scope.arguments)
}
fn write_history(path: &std::path::Path, history: &History) {
    let result = || -> std::io::Result<()> {
        let parent = path
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or(std::path::Path::new("."));
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&history.encode())?;
        file.persist(path).map_err(|error| error.error)?;
        Ok(())
    };
    let _ = result();
}
fn cached_work(cache: CacheCommit<'_>) -> Option<u64> {
    let loaded = cache.read().loaded()?;
    let notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)?;
    let count = notes.counts.notes;
    if count != loaded.index.len() {
        return None;
    }
    let mut bytes = 0u64;
    for note in notes.into_notes() {
        bytes = bytes.checked_add(note.size)?;
    }
    Some(work(bytes, count))
}

/// Bounded metadata and 20-byte header inspection, never payload hashing.
/// All but a tiny fixed entry object must have resized; unchanged expensive
/// work, archives, scripts, DSOs and newly introduced bitcode abstain.
fn broad_resize(cache: CacheCommit<'_>) -> Option<u64> {
    let loaded = cache.read().loaded()?;
    let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)?;
    if notes.counts.notes != loaded.index.len() || notes.counts.misses != 0 {
        return None;
    }
    let mut changed = 0;
    let mut unchanged = 0u64;
    let mut total = 0u64;
    for _ in 0..notes.counts.notes {
        let note = notes.cursor.next_note()?;
        let entry = loaded.index.get(note.path.as_bytes())?;
        if entry.patch.is_empty() || !entry.mergescan.is_empty() {
            return None;
        }
        let meta = std::fs::metadata(note.path).ok()?;
        if !meta.is_file() {
            return None;
        }
        total = total.checked_add(meta.len())?;
        // File-size changes are sufficient to reject null reuse without any
        // timestamp or content assumptions. A cheap class check protects the
        // cold estimate when an object was replaced by another input format.
        if meta.len() != note.size {
            let mut header = [0; 20];
            std::fs::File::open(note.path)
                .ok()?
                .read_exact(&mut header)
                .ok()?;
            if header[..7] != *b"\x7fELF\x02\x01\x01" || header[16..20] != [1, 0, 62, 0] {
                return None;
            }
            changed += 1;
        } else {
            unchanged = unchanged.checked_add(work(meta.len(), 1))?;
            if unchanged > 65536 {
                return None;
            }
        }
    }
    // Enforce the same existing early-resize refusal threshold, and abstain
    // when the workload's scale changed enough to invalidate learned rates.
    let old = cached_work(cache)?;
    let current = work(total, notes.counts.notes);
    (changed > 128 && current >= old / 2 && current <= old.saturating_mul(2)).then_some(unchanged)
}
