//! Whole-invocation routing. Advice only selects cold computation; it can
//! never substitute for the relink cache's input/output correctness proofs.
use bald_args_types::Args;
use bald_cache_path_policy::{CachePaths, opened::Inputs as OpenedInputs};
use bald_input_cache_format::recorded::RecordedCommand;
use bald_input_cache_notes::DecodedCacheNotes;
use bald_input_cache_state::{CacheCommit, CacheHandles};
use bald_input_format::InputFormat;
use bald_input_name::MetadataIdentity;
use bald_relink_cost::{Cost, ENCODED_LEN, History, work};
use std::io::Read;
use std::path::PathBuf;
use std::time::Instant;
pub mod continuation;
mod inputs;
#[cfg(test)]
mod tests;

struct Snapshot {
    wall: Instant,
    cpu: f64,
}
impl Snapshot {
    fn now() -> Self {
        Self { wall: Instant::now(), cpu: bald_timing::own_usage().cpu_seconds() }
    }
    fn elapsed(&self) -> Cost {
        Cost {
            wall: self.wall.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64,
            cpu: ((bald_timing::own_usage().cpu_seconds() - self.cpu).max(0.0) * 1e9) as u64,
        }
    }
}

/// How this link is executed and what its teardown records.
enum Route {
    /// A full link that refreshes the primary cache.
    Full,
    /// A full link after a skipped refresh: teardown also counts a recovery.
    Recovery,
    /// Cache preparation deferred: the link records a compact null proof
    /// and the inputs it read, for the next link's census.
    Cold { inputs: Vec<inputs::Record> },
}

impl Route {
    fn cold(&self) -> bool {
        match self {
            Self::Cold { .. } => true,
            Self::Full | Self::Recovery => false,
        }
    }
}

pub struct Strategy<'link> {
    cache: CacheCommit<'link>,
    path: Option<PathBuf>,
    history: Option<History>,
    started: Option<Snapshot>,
    execution: Cost,
    inspection: Cost,
    before_null: Option<u64>,
    rebound: Option<(u64, u64)>,
    work: u64,
    route: Route,
    capture_layout: bool,
    fast: bool,
    previous_fast: bool,
    opened: OpenedInputs<'link>,
    /// A first link's cold route (see [`first_link_cold`]).
    first: bool,
    /// Whether it records its inputs: a null proof needs 129 of them.
    first_records: bool,
}
impl<'link> Strategy<'link> {
    pub fn begin(
        cache: CacheCommit<'link>,
        args: &Args<'_>,
        format: InputFormat,
        paths: Option<&CachePaths>,
        storage: &'link bald_input_storage::LinkStorage,
        continuation: Option<Box<continuation::ColdContinuation<'link>>>,
        input_bytes: Option<u64>,
    ) -> Self {
        let mut strategy = Self {
            cache,
            path: None,
            history: None,
            started: None,
            execution: Cost::default(),
            inspection: Cost::default(),
            before_null: None,
            rebound: None,
            work: 0,
            route: Route::Full,
            capture_layout: args.elf.layout.build_id.is_none()
                && !args.elf.layout.content.zero_to_bss
                && !args.elf.optimization.balanced_order.enabled()
                && args.elf.layout.section_order == bald_args_elf::SectionOrder::Input,
            fast: false,
            previous_fast: false,
            opened: Default::default(),
            first: false,
            first_records: false,
        };
        if let Some(continuation) = continuation
            && bald_input_cache_store::disown_output(cache).is_ok()
        {
            strategy.path = Some(continuation.path);
            strategy.history = Some(continuation.history);
            strategy.started = Some(continuation.started);
            strategy.inspection = continuation.inspection;
            strategy.work = continuation.work;
            strategy.route = Route::Cold { inputs: continuation.records };
            strategy.opened = continuation.opened;
            if args.common.stats {
                eprintln!(
                    "bald: relink strategy: cold execution; cache preparation deferred (measured cold continuation)"
                );
            }
            return strategy;
        }
        if let Some(why) = speculative_cold(cache, args, format, input_bytes)
            && bald_input_cache_store::disown_output(cache).is_ok()
        {
            strategy.route = Route::Cold { inputs: Vec::new() };
            strategy.first = true;
            strategy.first_records = args.common.inputs.len() >= 129;
            if args.common.stats {
                eprintln!("bald: relink strategy: cold execution; cache preparation deferred ({why})");
            }
            return strategy;
        }
        if let Some(recovery) = cache.read().recovery() {
            strategy.before_null = cache.output_path().and_then(inputs::output_identity);
            strategy.path = Some(bald_input_cache_io::side_file(&recovery.path, ".relink-policy"));
            strategy.history = Some(History {
                executable: bald_input_cache_format::exe_identity(),
                arguments: recovery.arguments.args_hash(),
                ..History::default()
            });
            strategy.work = recovery.work;
            strategy.route = Route::Recovery;
            strategy.started = Some(Snapshot::now());
            return strategy;
        }
        // Preserve expensive transforms and unknown input classes. Small links
        // do not pay for an extra history read or metadata sweep.
        let loaded = cache.read().loaded();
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
            || !args.elf.linking.plugin_opts.is_empty()
            || args.elf.linking.fat_lto_objects
            || !args.elf.optimization.remap_inputs.is_empty()
            || loaded.is_some_and(|loaded| loaded.out_size < 1 << 20 || !(129..=65536).contains(&loaded.index.len()))
            || (loaded.is_none() && args.common.inputs.len() < 129)
        {
            return strategy;
        }
        let Some(path) = cache.cache_path() else {
            return strategy;
        };
        let mut name = path.as_os_str().to_os_string();
        name.push(".relink-policy");
        strategy.path = Some(PathBuf::from(name));
        let Some(loaded) = loaded else {
            // Capture the first full execution separately from preparation.
            // Confirm actual count and output size before recording advice.
            strategy.started = Some(Snapshot::now());
            strategy.history = Some(fresh_history(cache));
            return strategy;
        };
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
        // A newer successful preparation makes any surviving skipped-refresh
        // advice stale (for example, if its replacement could not be written).
        let recorded = loaded.recorded_command();
        if history.skipped && recorded != RecordedCommand::Unrecorded {
            history = fresh_history(cache);
        }
        // Deferring preparation pays only through the cold null proof, which
        // only Unix publishes (bald_relink_null::publish): elsewhere the next
        // unchanged link would lose its null link.
        if cfg!(unix)
            && history.skip_pays(work, history.probe_cost(work), 0)
            && (loaded.args_hash == history.arguments || (history.skipped && recorded.strict().is_none()))
        {
            let probe = Snapshot::now();
            let previous = history
                .skipped
                .then(|| {
                    cache.output_path().and_then(|output| {
                        inputs::read(strategy.path.as_ref().unwrap(), history.cold_inputs, loaded.index.len(), output)
                    })
                })
                .flatten();
            let census = if history.skipped && previous.is_none() {
                None
            } else {
                broad_edit(loaded, previous.as_deref(), paths, storage)
            };
            let probe_cost = probe.elapsed();
            strategy.inspection = probe_cost;
            history.record_probe(work, probe_cost);
            if let Some((_, current_work, _, _)) = &census {
                strategy.work = *current_work;
            }
            if let Some((unchanged_work, current_work, current, opened)) = census
                && history.skip_pays(current_work, probe_cost, unchanged_work)
                && bald_input_cache_store::disown_output(cache).is_ok()
            {
                strategy.route = Route::Cold { inputs: current };
                strategy.opened = opened;
                if args.common.stats {
                    eprintln!(
                        "bald: relink strategy: cold execution; cache preparation deferred (measured payback policy)"
                    );
                    let refresh = history.refresh.scale(current_work, 1 << 20);
                    eprintln!(
                        "bald: relink payback: {} recent links, {} fast opportunities; estimated refresh {} wall ns, {} CPU ns; inspection {} wall ns, {} CPU ns",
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
            if !strategy.route.cold() {
                history.defer_probe();
            }
        }
        if history.skipped && !strategy.route.cold() {
            strategy.route = Route::Recovery;
        }
        strategy.history = Some(history);
        strategy
    }

    pub fn handles(&self, original: CacheHandles<'link>) -> CacheHandles<'link> {
        if self.first {
            // The inputs, for the null proof a link unchanged since takes,
            // where there are enough for one (see `bald_relink_null`).
            if self.first_records { original.inputs_only() } else { CacheHandles::new(None) }
        } else if self.route.cold()
            && cfg!(unix)
            && self.work <= 64 << 20
            && self.cache.read().loaded().is_some_and(|l| l.out_size <= 64 << 20)
        {
            if self.capture_layout { original.inputs_and_placements() } else { original.inputs_only() }
        } else if self.route.cold() {
            CacheHandles::new(None)
        } else {
            original
        }
    }
    pub fn take_opened(&mut self) -> OpenedInputs<'link> {
        std::mem::take(&mut self.opened)
    }

    fn rebind_null(&self, before: u64, after: u64) {
        let (Some(path), Some(recovery)) = (&self.path, self.cache.read().recovery()) else {
            return;
        };
        let scope = History {
            executable: bald_input_cache_format::exe_identity(),
            arguments: recovery.arguments.args_hash(),
            ..History::default()
        };
        let Some(mut history) = read_history(path, &scope).filter(|h| h.skipped) else {
            return;
        };
        let Some(data) = inputs::rebind(path, history.cold_inputs, before, after) else {
            return;
        };
        if write_advice(&inputs::path(path), &data).is_ok() {
            history.cold_inputs = inputs::checksum(&data);
            write_history(path, &history);
        }
    }

    /// Capture execution before publication and teardown. Failed links never
    /// train the model. After a long fast episode, discard old full-heavy odds.
    pub fn linked(&mut self, cache: CacheCommit<'_>) {
        self.fast = bald_input_cache_state::fast_relink_committed(cache.read());
        if self.fast && bald_input_cache_state::recent_fast_relink(cache.read()) {
            if let Some(before) = self.before_null
                && cache.read().null_committed()
                && let Some(after) = cache.output_path().and_then(inputs::output_identity)
                && before != after
            {
                self.rebound = Some((before, after));
            }
            self.history = None;
            return;
        }
        if self.path.is_none() || (self.previous_fast && self.fast) {
            return;
        }
        if self.previous_fast {
            self.history = Some(fresh_history(self.cache));
            self.work = cached_work(self.cache).unwrap_or(1);
        } else if let Some(started) = &self.started {
            // The model charges inspection separately on both cold and full
            // routes, including a census that declined to route cold.
            self.execution = started.elapsed().minus(self.inspection);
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
        beside: Option<Box<dyn FnOnce() + Send + 'a>>,
    ) -> Result<(), bald_cache_metadata_types::CacheInvariantError> {
        if self.work == 0 && self.history.is_some() {
            self.work = initial_work(cache).unwrap_or(0);
            if self.work == 0 {
                self.history = None;
            }
        }
        let measure = self.history.is_some();
        let refresh = measure.then(Snapshot::now);
        let direct_inputs =
            if bald_input_cache_state::needs_direct_inputs(cache) { direct_inputs() } else { Vec::new() };
        input.run_before_cache();
        let result = bald_input_cache_state::finish_recording(cache, direct_inputs);
        let result = match result {
            Ok(finalized) => {
                if self.route.cold() {
                    let _ = bald_relink_null::publish::publish(finalized);
                    beside.into_iter().for_each(|job| job());
                } else {
                    // `beside` copies the output for the next link, which
                    // can find neither the copy nor the cache until both are
                    // done: a large link's took seconds one after the other.
                    // The copy carries the output's times, which a full link
                    // settles as the cache starts to record them.
                    if beside.is_some()
                        && !bald_input_cache_state::fast_relink_committed(cache.read())
                        && let Some(output) = cache.output_path()
                    {
                        let _ = bald_input_cache_store::output_identity(cache, output);
                    }
                    std::thread::scope(|scope| {
                        let copying = beside.map(|job| scope.spawn(job));
                        bald_input_cache_store::persist_best_effort(
                            finalized.with_dependency_order(dependencies),
                            foreground,
                        );
                        copying.into_iter().for_each(|copy| drop(copy.join()));
                    });
                }
                Ok(())
            }
            Err(error) => {
                bald_input_cache_store::disown_output_best_effort(cache);
                Err(error)
            }
        };
        bald_input_cache_store::finalize_output_best_effort(cache);
        if self.first
            && let (Some(path), Some(output)) = (self.cache.cache_path(), self.cache.output_path())
        {
            mark(path, output);
        }
        input.run_deferred();
        result?;
        if let Some((before, after)) = self.rebound.take() {
            self.rebind_null(before, after);
        }
        if let Some(history) = &mut self.history {
            history.cold_inputs = 0;
            if let Route::Cold { inputs: records } = &self.route
                && let Some(data) = self.cache.output_path().and_then(|output| inputs::encode(records, output))
                && let Some(path) = &self.path
                && write_advice(&inputs::path(path), &data).is_ok()
            {
                history.cold_inputs = inputs::checksum(&data);
            }
            if !self.previous_fast {
                history.observe(
                    self.work,
                    if self.route.cold() {
                        self.execution.plus(refresh.as_ref().unwrap().elapsed())
                    } else {
                        self.execution
                    },
                    refresh.unwrap().elapsed(),
                    self.fast,
                    self.route.cold(),
                );
            }
            if matches!(self.route, Route::Recovery) {
                history.record_recovery();
            }
            if let Some(path) = &self.path {
                write_history(path, history);
            }
        }
        Ok(())
    }
}

/// Inputs past this many bytes are prepared for at once, as asked or not.
const FIRST_COLD_MOST: u64 = 256 << 20;

/// Why a link that keeps a relink cache unasked (the incremental layout and
/// the cache both its defaults) defers its preparation as a cold link does,
/// recording only the inputs it read for a null proof, if it does. A cache
/// pays only through a later link that finds this link's output where it
/// left it, to patch in place:
///
/// - The first link of an output (no [`first_mark`] yet) cannot tell. A
///   build from scratch links most of its outputs once (a test suite's
///   hundreds of binaries): preparing their caches took Firedancer's 497
///   links 30% more CPU than linking them, and lost them a parallel build to
///   Mold. Its next link prepares. One past [`FIRST_COLD_MOST`] of inputs,
///   whose full relinks cost most, prepares at once.
/// - A link whose output's last link left it elsewhere, or changed (a build
///   that links to a temporary name and renames it, or strips it after):
///   no patch could have used a cache then, and preparing one took
///   Firedancer's relinks 11-17% more CPU for nothing. rustc deletes its
///   output before each link, and the copy kept beside the cache stands
///   for it: its links prepare.
fn speculative_cold(
    cache: CacheCommit<'_>,
    args: &Args<'_>,
    format: InputFormat,
    input_bytes: Option<u64>,
) -> Option<&'static str> {
    let unasked = cfg!(unix)
        && format == InputFormat::Elf
        && args.elf.linking.incremental
        && !args.common.relocatable
        && args.common.chroot.is_none()
        && !args.elf.linking.incremental_requested
        && matches!(bald_env::cache(args.common.cache.as_deref(), false), bald_env::CacheMode::Default);
    if !unasked {
        return None;
    }
    match previous_output_kept(cache)? {
        None => input_bytes
            .or_else(|| few_input_bytes(args))
            .is_some_and(|bytes| bytes <= FIRST_COLD_MOST)
            .then_some("first link"),
        Some(false)
            if !bald_output_retain::driven_by_rustc(bald_fast_relink_probe::direct_input_paths(
                &args.common.inputs,
            )) =>
        {
            Some("its last output was moved or changed")
        }
        Some(_) => None,
    }
}

/// Whether the output is as its last link left it: by the identity its cache
/// recorded, or a cold link's [`first_mark`]. `Some(None)` for its first link.
fn previous_output_kept(cache: CacheCommit<'_>) -> Option<Option<bool>> {
    let current = bald_input_cache_io::stat_path(cache.output_path()?).map(|(_, identity)| identity);
    // A cold link disowns the cache it found: the mark it left is newer.
    if let Some(loaded) =
        cache.read().loaded().map(|loaded| loaded.output().identity()).filter(|id| id.size != u64::MAX)
    {
        return Some(Some(current == Some(loaded)));
    }
    let Ok(mark) = std::fs::read(first_mark(cache.cache_path()?)) else {
        return Some(None);
    };
    let word = |at: usize| mark.get(at..at + 8).and_then(|bytes| Some(u64::from_le_bytes(bytes.try_into().ok()?)));
    let left =
        (|| Some(MetadataIdentity { size: word(0)?, mtime_ns: word(8)?, inode: word(16)?, device: word(24)? }))();
    Some(Some(left.is_some() && left == current))
}

/// The mark a cold link leaves beside its cache: the identity of the output
/// it left, empty if a build moved it away before the mark was made. Not the
/// output itself, which a build may link under another name and then rename
/// (Firedancer's `-o $@.tmp && mv $@.tmp $@`).
fn first_mark(cache: &std::path::Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".linked")
}

fn mark(cache: &std::path::Path, output: &std::path::Path) {
    let bytes = bald_input_cache_io::stat_path(output).map_or_else(Vec::new, |(_, id)| {
        [id.size, id.mtime_ns, id.inode, id.device].into_iter().flat_map(u64::to_le_bytes).collect()
    });
    let _ = std::fs::write(first_mark(cache), bytes);
}

/// What a link of a few inputs, which samples none for its pool, reads.
fn few_input_bytes(args: &Args<'_>) -> Option<u64> {
    let inputs = &args.common.inputs;
    (inputs.len() < 64).then(|| {
        (inputs.iter()).map(|input| bald_elf_estimate::input_size_estimate(None, input)).fold(0u64, u64::saturating_add)
    })
}

fn fresh_history(cache: CacheCommit<'_>) -> History {
    History {
        executable: bald_input_cache_format::exe_identity(),
        arguments: bald_input_cache_state::args_identity(cache.read()).map_or(0, |args| args.args_hash()),
        ..History::default()
    }
}
fn read_history(path: &std::path::Path, scope: &History) -> Option<History> {
    let mut bytes = Vec::with_capacity(ENCODED_LEN + 1);
    std::fs::File::open(path).ok()?.take((ENCODED_LEN + 1) as u64).read_to_end(&mut bytes).ok()?;
    History::decode(&bytes, scope.executable, scope.arguments)
}
fn write_history(path: &std::path::Path, history: &History) {
    let _ = write_advice(path, &history.encode());
}
fn write_advice(path: &std::path::Path, bytes: &[u8]) -> std::io::Result<()> {
    bald_atomic_write::replace(path, bytes)
}
fn cached_work(cache: CacheCommit<'_>) -> Option<u64> {
    loaded_work(cache.read().loaded()?)
}
fn loaded_work(loaded: &bald_input_cache_format::Loaded<'_>) -> Option<u64> {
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

fn initial_work(cache: CacheCommit<'_>) -> Option<u64> {
    if std::fs::metadata(cache.output_path()?).ok()?.len() < 1 << 20 {
        return None;
    }
    cache.read().with_recorded_inputs(|notes| {
        if !(129..=65536).contains(&notes.len()) {
            return None;
        }
        let bytes = notes.iter().try_fold(0u64, |sum, note| sum.checked_add(note.size))?;
        Some(work(bytes, notes.len()))
    })
}

/// Bounded metadata, headers and at most one 64 KiB same-size content sample.
/// All but a tiny fixed entry object must have changed; unchanged expensive
/// work, archives, scripts, DSOs and newly introduced bitcode abstain.
fn broad_edit<'a>(
    loaded: &bald_input_cache_format::Loaded<'_>,
    previous: Option<&[inputs::Record]>,
    paths: Option<&CachePaths>,
    storage: &'a bald_input_storage::LinkStorage,
) -> Option<(u64, u64, Vec<inputs::Record>, OpenedInputs<'a>)> {
    let mut notes = DecodedCacheNotes::decode(loaded.notes, loaded.notes_off)?;
    if notes.counts.notes != loaded.index.len() || notes.counts.misses != 0 {
        return None;
    }
    let mut changed = 0;
    let mut unchanged = 0u64;
    let mut total = 0u64;
    let mut sampled = false;
    let mut opened = OpenedInputs::new(paths);
    let mut current = Vec::with_capacity(notes.counts.notes);
    for index in 0..notes.counts.notes {
        let note = notes.cursor.next_note()?;
        let entry = loaded.index.get(note.path.as_bytes())?;
        if entry.patch.is_empty() || !entry.mergescan.is_empty() {
            return None;
        }
        let path = std::path::Path::new(note.path);
        let (file, meta) = opened.inspect(path).ok()?;
        let size = meta.len();
        total = total.checked_add(size)?;
        let time = bald_input_name::note_time(&meta);
        let record = inputs::Record::new(note.path, size, time);
        let before = previous.and_then(|records| records.get(index));
        if before.is_some_and(|before| !before.matches_path(record)) {
            return None;
        }
        current.push(record);
        // Metadata changes are advisory evidence of an edit, never permission
        // to reuse bytes. Same-size broad edits can also make preparing a
        // cache unprofitable after a measured run of full links. An unknown
        // recorded stamp alone is not evidence that an input changed.
        let old_time = before
            .map_or(bald_input_name::NoteTime { mtime_ns: note.mtime_ns, stamp: note.stamp }, |record| record.time);
        if size != before.map_or(note.size, |record| record.size)
            || time.mtime_ns != old_time.mtime_ns
            || (old_time.stamp != 0 && time.stamp != old_time.stamp)
        {
            let header = opened.header(path, &file, meta, storage).ok()?;
            if header[..7] != *b"\x7fELF\x02\x01\x01" || header[16..20] != [1, 0, 62, 0] {
                return None;
            }
            changed += 1;
            let expected = before.map_or(note.content_hash, |record| record.sample_hash);
            if size == before.map_or(note.size, |record| record.size) && size <= 65536 && expected != 0 && !sampled {
                // Abort timestamp-only churn before opening the rest. This
                // sample is advice only; it never authorizes cached bytes.
                let hash = if let Some(read) = opened.read_cold(path, paths, false) {
                    bald_input_fingerprint::probe_hash(read.data)
                } else {
                    let mut bytes = Vec::with_capacity(size as usize + 1);
                    std::fs::File::open(path).ok()?.take(size + 1).read_to_end(&mut bytes).ok()?;
                    if bytes.len() as u64 != size {
                        return None;
                    }
                    bald_input_fingerprint::probe_hash(&bytes)
                };
                if hash == expected {
                    return None;
                }
                current[index].sample_hash = hash;
                sampled = true;
            }
        } else {
            // Unchanged inputs can make a localized patch or null link valuable.
            unchanged = unchanged.checked_add(work(size, 1))?;
            if unchanged > 65536 {
                return None;
            }
        }
    }
    // Enforce the same existing early-resize refusal threshold, and abstain
    // when the workload's scale changed enough to invalidate learned rates.
    let old = loaded_work(loaded)?;
    let current_work = work(total, notes.counts.notes);
    if changed < 128 || current_work < old / 2 || current_work > old.saturating_mul(2) {
        return None;
    }
    Some((unchanged, current_work, current, opened))
}
