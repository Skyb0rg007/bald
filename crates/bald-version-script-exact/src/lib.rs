//! A version script's exact names, indexed to the node that owns each, and
//! the parse's decision of which words are exact names. A large script (a
//! Rust dylib lists every export) does both on several threads.
use bald_symbol_pattern::Pattern;
use bald_version_script_lex::Tok;
use hashbrown::HashTable;
use std::hash::BuildHasher;

/// An indexed pattern: where its name is spelled, and the first node to name
/// it, which owns it. The index stores no names; callers spell entries.
#[derive(Clone, Copy, Debug)]
pub struct Entry {
    pub node: u32,
    pub pattern: u32,
    pub owner: u32,
}

#[derive(Clone, Debug)]
pub struct ExactIndex {
    /// Shared by clones. A large script's names are split across shards by
    /// middle hash bits, built in parallel.
    shards: std::sync::Arc<[HashTable<Entry>]>,
    longest: usize,
}

impl Default for ExactIndex {
    fn default() -> Self {
        ExactIndex { shards: std::sync::Arc::new([HashTable::new()]), longest: 0 }
    }
}

/// Names (or tokens) before the work is worth several threads.
const PARALLEL_ITEMS: usize = 1 << 16;
const SHARDS: usize = 16;

fn hash(name: &[u8]) -> u64 {
    rustc_hash::FxBuildHasher.hash_one(name)
}

/// Middle hash bits, which hashbrown uses for neither its bucket index (low
/// bits) nor its control bytes (top bits).
fn shard(hash: u64, shards: usize) -> usize {
    (hash >> 32) as usize & (shards - 1)
}

/// Run `work(0..parts)` across at most sixteen scoped threads, the caller
/// taking the first share.
fn parallel(parts: usize, work: impl Fn(usize) + Sync) {
    let threads = std::thread::available_parallelism().map_or(1, usize::from).clamp(1, SHARDS).min(parts);
    std::thread::scope(|scope| {
        for thread in 1..threads {
            let work = &work;
            scope.spawn(move || (thread..parts).step_by(threads).for_each(work));
        }
        (0..parts).step_by(threads).for_each(&work);
    });
}

/// `fill(part, slice)` over `out` split into up to 16 parts, in parallel.
fn fill_parallel<T: Send>(out: &mut [T], fill: impl Fn(usize, &mut [T]) + Sync) {
    let chunk = out.len().div_ceil(SHARDS).max(1);
    let cells: Vec<std::sync::Mutex<&mut [T]>> = out.chunks_mut(chunk).map(std::sync::Mutex::new).collect();
    parallel(cells.len(), |part| {
        let mut cell = cells[part].lock().unwrap_or_else(|error| error.into_inner());
        fill(part * chunk, &mut cell);
    });
}

impl ExactIndex {
    /// Index the exact patterns of `lists`, each a node and its patterns, in
    /// order; a name's first entry owns it. `spelling` recovers an entry's name.
    pub fn build<'a>(lists: &[(u32, &'a [Pattern])], spelling: impl Fn(&Entry) -> &'a [u8] + Sync) -> Self {
        let total: usize = lists.iter().map(|(_, patterns)| patterns.len()).sum();
        let shards = if total >= PARALLEL_ITEMS { SHARDS } else { 1 };
        // Each part hashes its share of the patterns into per-shard buckets,
        // in order; each shard then takes its buckets part by part, so the
        // first node still owns a repeated name.
        let part = total.div_ceil(SHARDS).max(1);
        type Buckets = (usize, Vec<Vec<(u64, u32, u32)>>);
        let mut buckets: Vec<Buckets> = (0..total.div_ceil(part)).map(|_| (0, Vec::new())).collect();
        let bucket = |start: usize, out: &mut [Buckets]| {
            for (offset, (longest, buckets)) in out.iter_mut().enumerate() {
                let (mut first, mut left) = ((start + offset) * part, part);
                *buckets = (0..shards).map(|_| Vec::with_capacity(part / shards + part / (4 * shards))).collect();
                for (list, (_, patterns)) in lists.iter().enumerate() {
                    let skip = first.min(patterns.len());
                    let (taken, rest) = ((patterns.len() - skip).min(left), first - skip);
                    for (index, pattern) in patterns.iter().enumerate().skip(skip).take(taken) {
                        let Some(name) = pattern.exact_name() else { continue };
                        let key = hash(name);
                        buckets[shard(key, shards)].push((key, list as u32, index as u32));
                        *longest = (*longest).max(name.len());
                    }
                    (first, left) = (rest, left - taken);
                }
            }
        };
        if shards == 1 {
            bucket(0, &mut buckets)
        } else {
            fill_parallel(&mut buckets, bucket)
        }
        let longest = buckets.iter().map(|(longest, _)| *longest).max().unwrap_or(0);
        let build_shard = |which: usize| {
            let mut table = HashTable::with_capacity(buckets.iter().map(|(_, lists)| lists[which].len()).sum());
            for &(key, list, pattern) in buckets.iter().flat_map(|(_, lists)| &lists[which]) {
                let node = lists[list as usize].0;
                let entry = Entry { node, pattern, owner: node };
                let name = spelling(&entry);
                if table.find(key, |other| spelling(other) == name).is_none() {
                    table.insert_unique(key, entry, |entry| hash(spelling(entry)));
                }
            }
            table
        };
        let mut tables: Vec<HashTable<Entry>> = (0..shards).map(|_| HashTable::new()).collect();
        let build = |start: usize, out: &mut [HashTable<Entry>]| {
            for (offset, table) in out.iter_mut().enumerate() {
                *table = build_shard(start + offset);
            }
        };
        if shards == 1 {
            build(0, &mut tables)
        } else {
            fill_parallel(&mut tables, build)
        }
        ExactIndex { shards: tables.into(), longest }
    }

    /// The node that owns `name`, if the index lists it.
    pub fn get<'a>(&self, name: &[u8], spelling: impl Fn(&Entry) -> &'a [u8]) -> Option<usize> {
        if name.len() > self.longest {
            return None;
        }
        let key = hash(name);
        let table = &self.shards[shard(key, self.shards.len())];
        let entry = table.find(key, |entry| spelling(entry) == name)?;
        Some(entry.owner as usize)
    }

    pub fn is_empty(&self) -> bool {
        self.shards.iter().all(HashTable::is_empty)
    }

    /// Follow the nodes after one is inserted at the front.
    pub fn shift_nodes(&mut self) {
        let mut shards = self.shards.to_vec();
        for entry in shards.iter_mut().flat_map(HashTable::iter_mut) {
            entry.node += 1;
            entry.owner += 1;
        }
        self.shards = shards.into();
    }
}

/// For a large script, which tokens are ASCII words the parse keeps as
/// exact names, decided in parallel.
pub struct ExactWords {
    flags: Vec<bool>,
    /// Where the last measured run too short to take at once ends.
    short_run_end: usize,
}

impl ExactWords {
    /// Whether the word at `pos` is an exact name.
    pub fn is_exact(&self, pos: usize) -> bool {
        self.flags[pos]
    }
    /// A long run of exact `name;` pairs at `pos`, taken at once, and its
    /// length in tokens.
    pub fn take_run(&mut self, toks: &mut [Tok], pos: usize) -> Option<(Vec<Pattern>, usize)> {
        // A short run is measured once, not again from each of its words.
        if pos < self.short_run_end {
            return None;
        }
        let len = exact_run_len(&toks[pos..], &self.flags[pos..]);
        if len / 2 < EXACT_RUN {
            self.short_run_end = pos + len;
            return None;
        }
        Some((take_exact_run(&mut toks[pos..pos + len]), len))
    }
}

/// [`ExactWords`] for a large script; `None` for a small one.
pub fn exact_words(toks: &[Tok], lld: bool) -> Option<ExactWords> {
    exact_flags(toks, lld).map(|flags| ExactWords { flags, short_run_end: 0 })
}

fn exact_flags(toks: &[Tok], lld: bool) -> Option<Vec<bool>> {
    if toks.len() < PARALLEL_ITEMS {
        return None;
    }
    let mut flags = vec![false; toks.len()];
    fill_parallel(&mut flags, |start, out| {
        for (flag, tok) in out.iter_mut().zip(&toks[start..]) {
            *flag = matches!(tok, Tok::Word(word) if word.is_ascii() && Pattern::owned_is_exact(word, lld));
        }
    });
    Some(flags)
}

/// Word-and-semicolon pairs before the parse takes a run of them at once.
const EXACT_RUN: usize = 1 << 12;

/// Length in tokens of the run of `word ;` pairs at the start of `toks`
/// whose words `exact` marks as exact names.
fn exact_run_len(toks: &[Tok], exact: &[bool]) -> usize {
    let mut end = 0;
    while end + 1 < toks.len() && exact[end] && toks[end + 1] == Tok::Semi {
        end += 2;
    }
    end
}

/// The patterns of a run [`exact_run_len`] measured, taking each word's
/// bytes; a long run converts on several threads.
fn take_exact_run(toks: &mut [Tok]) -> Vec<Pattern> {
    let take = |pair: &mut [Tok]| {
        let Tok::Word(word) = &mut pair[0] else { unreachable!("an exact run alternates words and semicolons") };
        // SAFETY: `exact_words` checked the word is ASCII, which is valid UTF-8.
        Pattern::Exact(unsafe { bald_symbol_pattern::text::Name::from_utf8_unchecked(std::mem::take(word)) })
    };
    let count = toks.len() / 2;
    if count < PARALLEL_ITEMS {
        return toks.chunks_mut(2).map(take).collect();
    }
    let mut out: Vec<Pattern> = (0..count).map(|_| Pattern::Any).collect();
    let chunk = count.div_ceil(SHARDS);
    let cells: Vec<std::sync::Mutex<(&mut [Pattern], &mut [Tok])>> =
        out.chunks_mut(chunk).zip(toks.chunks_mut(2 * chunk)).map(std::sync::Mutex::new).collect();
    parallel(cells.len(), |part| {
        let mut cell = cells[part].lock().unwrap_or_else(|error| error.into_inner());
        let (patterns, pairs) = &mut *cell;
        for (slot, pair) in patterns.iter_mut().zip(pairs.chunks_mut(2)) {
            *slot = take(pair);
        }
    });
    out
}
