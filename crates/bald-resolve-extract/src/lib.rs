//! Archive-member reachability and extraction.

use rayon::prelude::*;

use bald_elf::*;
use bald_input::{GsymMeta, LazySym, LoadedFile, RawInput};
use bald_resolve_types::{NSHARDS, build_wrap_rename, name_confirm, name_hash, same_name};

/// Archive member extraction as a reachability fixpoint (mold's model).
///
/// Eager files (command-line objects) are live. A lazy file (archive member)
/// becomes live when either:
///   1. a strong undefined reference in the live set has no definition in
///      the live set, and this member is the first (in command-line order)
///      to define that symbol; or
///   2. the live set has only a *common* (tentative) definition of a symbol
///      and this member is the first to define it for real (non-weak,
///      non-common) — the classic "archive definition upgrades a common".
///
/// Weak undefined references never extract members, but bind to a member's
/// definition if it was extracted for another reason — matching GNU/mold.
///
/// Unlike GNU ld's positional left-to-right rescan, the fixpoint sees all
/// files at once, so circular archive dependencies work without
/// --start-group and definitions from later objects prevent pointless
/// extraction. This matches mold's (deliberate) deviation.
pub fn select_live(files: &[LoadedFile], undefined: &[String], wrap: &[String]) -> Vec<bool> {
    select_live_pipelined(files, undefined, wrap, None, None, None)
}

/// A symbol-level view of either the materialized inputs used by ordinary
/// archive extraction or the pre-plugin raw inputs used to decide which lazy
/// LTO members should ever reach the compiler.
enum ExtractionView<'a> {
    Object(&'a bald_input::ObjectFile),
    Summary {
        name: &'static str,
        data: &'static [u8],
        syms: &'a [LazySym],
        meta: &'static [GsymMeta],
        lazy: bool,
    },
    Dso(&'a bald_dynamic::SharedObject),
}

trait ExtractionInput: Sync {
    fn extraction_view(&self) -> ExtractionView<'_>;
}

impl ExtractionInput for LoadedFile {
    fn extraction_view(&self) -> ExtractionView<'_> {
        match self {
            LoadedFile::Eager(object) => ExtractionView::Object(object),
            LoadedFile::Lazy {
                name,
                data,
                syms,
                meta,
            } => ExtractionView::Summary {
                name,
                data,
                syms,
                meta,
                lazy: true,
            },
            LoadedFile::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

impl ExtractionInput for RawInput {
    fn extraction_view(&self) -> ExtractionView<'_> {
        match self {
            RawInput::Object(object) => ExtractionView::Object(object),
            RawInput::Lto(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms.unwrap_or(&[]),
                meta: unit.meta,
                lazy: unit.lazy,
            },
            RawInput::Member(unit) => ExtractionView::Summary {
                name: unit.name,
                data: unit.data,
                syms: unit.syms,
                meta: unit.meta,
                lazy: true,
            },
            RawInput::Dso(dso) => ExtractionView::Dso(dso),
        }
    }
}

/// Why one archive member joined the link: the symbol that pulled it in, and
/// the input whose reference to that symbol did it. `--why-extract` prints
/// this, and nothing else can reconstruct it — by the time the link has a
/// symbol table, the chain of references that reached each member is gone.
pub struct WhyExtract {
    pub member: u32,
    /// Index into the same file list, or `WHY_COMMAND_LINE`.
    pub referrer: u32,
    pub symbol: &'static [u8],
}

/// A `-u NAME` on the command line references a symbol no input does.
pub const WHY_COMMAND_LINE: u32 = u32::MAX;

/// Select archive members before the linker plugin is loaded. This is
/// optional because raw LLVM bitcode has no pre-plugin symbol summary; in
/// that case the caller must preserve the historical conservative behavior
/// and offer every lazy IR member to the plugin.
pub fn select_live_raw(
    files: &[RawInput],
    undefined: &[String],
    wrap: &[String],
) -> Option<Vec<bool>> {
    if files
        .iter()
        .any(|file| matches!(file, RawInput::Lto(unit) if unit.syms.is_none()))
    {
        return None;
    }
    Some(select_live_inputs(files, undefined, wrap, None, None, None))
}

/// Select ordinary archive members directly from the expansion table while
/// pipelining parses of extracted members into the same indexed slots used by
/// the loaded-file path.
pub fn select_live_raw_pipelined(
    files: &[RawInput],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&bald_input::PreParsed>,
    on_parsed: Option<&(dyn Fn(usize, &'static bald_input::ObjectFile) + Sync)>,
    why: Option<&mut Vec<WhyExtract>>,
) -> Vec<bool> {
    debug_assert!(!files.iter().any(|file| matches!(file, RawInput::Lto(_))));
    select_live_inputs(files, undefined, wrap, pre, on_parsed, why)
}

/// The extraction fixpoint, optionally PIPELINED against the full parse of
/// the members it extracts.
///
/// The drain is a serial worklist: on a debug Rust link it holds ~2.2 of 16
/// cores for 3.4 ms while the pool idles, and the phase immediately after it
/// parses exactly the members this loop just marked. Parsing a member is a
/// pure function of its bytes and depends on nothing the drain computes
/// later, so each parse is spawned the moment its member is marked and lands
/// in an indexed slot. The scope joins them before returning, so the work has
/// simply moved into the idle window — same objects, same order.
pub fn select_live_pipelined(
    files: &[LoadedFile],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&bald_input::PreParsed>,
    on_parsed: Option<&(dyn Fn(usize, &'static bald_input::ObjectFile) + Sync)>,
    why: Option<&mut Vec<WhyExtract>>,
) -> Vec<bool> {
    select_live_inputs(files, undefined, wrap, pre, on_parsed, why)
}

fn select_live_inputs<T: ExtractionInput>(
    files: &[T],
    undefined: &[String],
    wrap: &[String],
    pre: Option<&bald_input::PreParsed>,
    on_parsed: Option<&(dyn Fn(usize, &'static bald_input::ObjectFile) + Sync)>,
    mut why: Option<&mut Vec<WhyExtract>>,
) -> Vec<bool> {
    // --why-extract. Off, this is one bool the branch predictor sees once
    // per push site; on, it keeps a name and a referrer beside every queue
    // entry, which is the only way to answer the question after the fact —
    // the queue itself holds hashes, deliberately.
    let want_why = why.is_some();
    let xdbg = std::env::var_os("BALD_EXTRACT_STATS").is_some();
    let mut xt0 = std::time::Instant::now();
    let mut xmark = |what: &str| {
        if xdbg {
            let now = std::time::Instant::now();
            eprintln!("extract.{what}: {:.3} ms", (now - xt0).as_secs_f64() * 1e3);
            xt0 = now;
        }
    };
    // These are resolution ranks, not just defined/undefined states.  A weak
    // definition satisfies an ordinary undefined reference, but it must not
    // suppress the archive search that upgrades a live common with a strong
    // definition.  Keeping weak below common makes the monotone max fold
    // express both rules directly.
    const NO_DEF: u8 = 0;
    const WEAK_DEF: u8 = 1;
    const COMMON_DEF: u8 = 2;
    const REAL_DEF: u8 = 3;

    let mut live: Vec<bool> = files
        .iter()
        .map(|file| {
            !matches!(
                file.extraction_view(),
                ExtractionView::Summary { lazy: true, .. }
            )
        })
        .collect();
    // No archive members to extract: every eager file is already live and the
    // whole reachability fixpoint (building the lazy map and definition state,
    // plus a pass over every global symbol) is dead work. This is the common
    // case for object-only and DSO-only links, and skipping it avoids hashing every
    // symbol name a second time (resolve() interns them all again anyway).
    if !files.iter().any(|file| {
        matches!(
            file.extraction_view(),
            ExtractionView::Summary { lazy: true, .. }
        )
    }) {
        return live;
    }
    // Archive extraction must see the same undefined-reference names as
    // final resolution. Otherwise __real_sym remains under that spelling in
    // the extraction worklist, the member defining sym stays lazy, and the
    // later --wrap rename turns it into an undefined symbol. Definitions are
    // never renamed.
    let wrap_rename = build_wrap_rename(wrap);
    // INVERTED design: extraction only ever consults eager/DSO definition
    // state for names some archive member DEFINES — a member lookup for any
    // other name returns nothing and the pop is a no-op regardless of
    // state. So instead of ingesting every eager global (~2M symbols on a
    // mold relink) into a definition-state map, build a hashed table of the
    // LAZY name space first (tens of thousands of names), and have the
    // eager pass PROBE it: the overwhelming majority of symbols miss in a
    // few instructions and contribute nothing. Definition state is then
    // tracked only for lazy-defined names in those same entries. Extracted
    // members can only add definitions already represented there, which keeps
    // every pop's semantics identical to the full-map design.
    const NO_MEMBER: u32 = u32::MAX;
    // The containing shard supplies the deterministic route. First in
    // command-line order wins, like the serial scan. `state` is filled only
    // after the parallel table build and eager scan have joined, then updated
    // by the serial drain. It fits in the entry's existing tail padding.
    struct LazyEntry {
        c: u64,
        len: u32,
        any_member: u32,
        real_member: u32,
        state: u8,
    }
    struct LazyTab {
        /// Sharded by deterministic route, the same way resolution shards its
        /// interning tables: every occurrence of a name lands in exactly one
        /// shard, so the shards have no cross-talk and can be built in
        /// parallel.
        shards: Vec<hashbrown::HashTable<LazyEntry>>,
        /// `shards.len() - 1`; the count is a power of two so routing is a
        /// mask. One shard is the serial build, and `find` still works
        /// unchanged because the mask is then 0.
        shard_mask: usize,
        /// One-level Bloom prescreen over the lazy names' keyed hash bits: the
        /// eager pass probes this table ~once per global symbol in the link
        /// and almost always misses, so a 64KB bit test that rejects most
        /// misses in a few instructions beats even a single hash-table
        /// group probe. False positives just fall through to the real find.
        bloom: Vec<u64>,
    }
    const BLOOM_WORDS: usize = 1 << 13; // 64KB, 2^19 bits
    impl LazyTab {
        #[inline]
        fn bloom_slot(c: u64) -> (usize, u64) {
            let bit = (c >> 45) as usize; // 19 high keyed bits, independent of route bits
            (bit >> 6, 1u64 << (bit & 63))
        }
        /// The Bloom prescreen alone, for callers that want to reject a
        /// symbol before paying to fetch anything else about it.
        #[inline]
        fn may_contain(&self, c: u64) -> bool {
            let (w, m) = Self::bloom_slot(c);
            self.bloom[w] & m != 0
        }
        #[inline]
        fn find(&self, h: u64, c: u64, len: usize) -> Option<(u32, u32)> {
            let (w, m) = Self::bloom_slot(c);
            if self.bloom[w] & m == 0 {
                return None;
            }
            self.shards[(h as usize) & self.shard_mask]
                .find(c, |e| same_name(e.c, e.len as usize, c, len))
                .map(|e| (e.any_member, e.real_member))
        }
        #[inline]
        fn state_and_members(&self, h: u64, c: u64, len: usize) -> Option<(u8, u32, u32)> {
            // Drain work is hit-heavy. Reusing the eager pass's Bloom screen
            // here added a load to every hit and measured worse than probing
            // the table directly on the large Rust archive link.
            self.shards[(h as usize) & self.shard_mask]
                .find(c, |e| same_name(e.c, e.len as usize, c, len))
                .map(|e| (e.state, e.any_member, e.real_member))
        }
        #[inline]
        fn raise_state(&mut self, h: u64, c: u64, len: usize, state: u8) {
            let entry = self.shards[(h as usize) & self.shard_mask]
                .find_mut(c, |e| same_name(e.c, e.len as usize, c, len))
                .expect("definition from lazy member missing from lazy table");
            entry.state = entry.state.max(state);
        }
    }
    // The archive summary emitted parser-native metadata while each string
    // table was already hot, so extraction only retains and indexes it here.
    let lazy_meta: Vec<(&'static [GsymMeta], usize)> = files
        .iter()
        .enumerate()
        .map(|(i, file)| {
            let ExtractionView::Summary {
                syms,
                meta,
                lazy: true,
                ..
            } = file.extraction_view()
            else {
                return (&[][..], 0);
            };
            debug_assert_eq!(syms.len(), meta.len());
            let table_rows = syms
                .iter()
                .filter(|&&sym| {
                    matches!(
                        sym,
                        LazySym::Def(_) | LazySym::Common(_) | LazySym::StrongDef(_)
                    )
                })
                .count();
            if let Some(p) = pre {
                p.remember_globals(i, meta);
            }
            (meta, table_rows)
        })
        .collect();
    xmark("lazy_meta");
    let lazy_total: usize = lazy_meta.iter().map(|(_, n)| *n).sum();
    xmark("lazy_alloc");
    // Build the table in parallel, one shard per task.
    //
    // This fold used to run on the drain thread — 0.75-1.5 ms on a debug Rust
    // link, the second serial block in a phase that was already the worst
    // parallelised in the linker (x4.1 cpus against write's x14.6).
    //
    // It is safe to split because both member fields are a MINIMUM over file
    // index: `any` is the first file defining the name at all, `real` the
    // first defining it strongly. Min is commutative and associative, so the
    // result depends only on each shard seeing all of its own occurrences in
    // command-line order — not on the shards running in any particular order,
    // or at all sequentially. A shard is a pure function of the deterministic
    // route, so every occurrence of a name lands in the same one, and each
    // shard walks files 0..n in order. That makes first-wins identical to the
    // serial fold, by the same argument resolution already relies on for its
    // own sharded tables.
    //
    // Each shard rescans the whole of `lazy_meta` and skips what is not
    // its own rather than paying a bucketing pass first. The redundant reads
    // are cheap: the array is ~1.8 MB on the largest link measured, so every
    // shard after the first reads it out of L3, and the skip is a mask and a
    // compare.
    // One task per shard, so the split has to be worth a spawn plus the
    // shard's own table — and on a small archive corpus it is not. Measured
    // against the serial fold, musl's 5,054 lazy names split 16 ways LOST
    // 1.9%, and W6's 7,714 saved only 0.09 ms. Keep those at one shard.
    //
    // The original large path used all 16 resolution shards, fitted on a
    // 16-worker run. Production now caps this W10 link at 12 workers: sixteen
    // equal rescans finish as a 12+4 tail wave. Eight tasks finish in one wave
    // and halve the redundant metadata scans while their tables remain small.
    // Four saves still more instructions but loses 2.9% cold wall from too
    // little width, so eight is the measured latency point.
    const SHARD_ABOVE: usize = 1 << 14;
    const LARGE_LAZY_SHARDS: usize = NSHARDS / 2;
    let nshards = if lazy_total >= SHARD_ABOVE {
        LARGE_LAZY_SHARDS
    } else {
        1
    };
    let bloom_atomic: Vec<std::sync::atomic::AtomicU64> = (0..BLOOM_WORDS)
        .map(|_| std::sync::atomic::AtomicU64::new(0))
        .collect();
    let shards: Vec<hashbrown::HashTable<LazyEntry>> = (0..nshards)
        .into_par_iter()
        .map(|s| {
            let mut map: hashbrown::HashTable<LazyEntry> =
                hashbrown::HashTable::with_capacity(lazy_total / nshards + 1);
            for (i, &(hsyms, _)) in lazy_meta.iter().enumerate() {
                let ExtractionView::Summary {
                    syms, lazy: true, ..
                } = files[i].extraction_view()
                else {
                    continue;
                };
                for (sym, m) in syms.iter().zip(hsyms) {
                    let real = match *sym {
                        LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => continue,
                        LazySym::Def(_) | LazySym::Common(_) => false,
                        LazySym::StrongDef(_) => true,
                    };
                    let h = m.h;
                    let c = m.c;
                    if (h as usize) & (nshards - 1) != s {
                        continue;
                    }
                    // Shards partition on deterministic route bits and the
                    // bloom indexes on keyed bits, so two shards can touch the
                    // same word. Relaxed is enough: these are pure bit-sets
                    // with no ordering relationship, and every one of them
                    // happens before the join that publishes the table.
                    let (bw, bm) = LazyTab::bloom_slot(c);
                    bloom_atomic[bw].fetch_or(bm, std::sync::atomic::Ordering::Relaxed);
                    match map.entry(
                        c,
                        |e| same_name(e.c, e.len as usize, c, m.len as usize),
                        |e| e.c,
                    ) {
                        hashbrown::hash_table::Entry::Occupied(mut o) => {
                            let e = o.get_mut();
                            if real && e.real_member == NO_MEMBER {
                                e.real_member = i as u32;
                            }
                        }
                        hashbrown::hash_table::Entry::Vacant(vac) => {
                            vac.insert(LazyEntry {
                                c,
                                len: m.len,
                                any_member: i as u32,
                                real_member: if real { i as u32 } else { NO_MEMBER },
                                state: NO_DEF,
                            });
                        }
                    }
                }
            }
            map
        })
        .collect();
    let mut lazy = LazyTab {
        shard_mask: shards.len() - 1,
        shards,
        bloom: bloom_atomic.into_iter().map(|a| a.into_inner()).collect(),
    };
    xmark("lazy_maps");

    // Queue probes need the two hashes and name length, but never the name
    // bytes themselves. Keeping the fat slice here made every seed and drain
    // entry 40 bytes; this order packs the complete lookup key into 24.
    type QueueEntry = (u64, u64, u32, bool);
    let mut queue: Vec<QueueEntry> = Vec::new();
    // Exactly parallel to `queue` when --why-extract is on, empty otherwise:
    // (symbol, referring file).
    let mut cause: Vec<(&'static [u8], u32)> = Vec::new();
    // -u/--undefined names act as strong undefined references from the
    // command line itself: they extract archive members like any other ref.
    // GNU does not apply --wrap to this option-level seed; --wrap renames
    // undefined symbol occurrences in input objects, not a literal -u name.
    for name in undefined {
        let raw: &'static [u8] = Box::leak(name.clone().into_bytes().into_boxed_slice());
        queue.push((name_hash(raw), name_confirm(raw), raw.len() as u32, false));
        if want_why {
            cause.push((raw, WHY_COMMAND_LINE));
        }
    }
    // Every extracted member's symbols are folded in here — and their name
    // identities are now carried from the member summary scan. Before round
    // 223, recomputing them here cost one full keyed scan plus the route sample
    // per symbol on the serial drain thread: 5.41 ms of a
    // 47.8 ms debug Rust link, the single largest sub-item in that link.
    // `hashes` is the same member's row of `lazy_meta`, 1:1 with `syms`, so
    // the values are identical by construction — this never recomputes or
    // throws them away.
    let scan = |syms: &[LazySym],
                hashes: &[GsymMeta],
                lazy: &mut LazyTab,
                queue: &mut Vec<QueueEntry>,
                cause: &mut Vec<(&'static [u8], u32)>,
                from: u32| {
        debug_assert_eq!(syms.len(), hashes.len());
        for (sym, m) in syms.iter().zip(hashes) {
            match *sym {
                LazySym::StrongUndef(name) => {
                    if let Some(&renamed) = wrap_rename.get(name) {
                        queue.push((
                            name_hash(renamed),
                            name_confirm(renamed),
                            renamed.len() as u32,
                            false,
                        ));
                        if want_why {
                            cause.push((renamed, from));
                        }
                    } else {
                        queue.push((m.h, m.c, name.len() as u32, false));
                        if want_why {
                            cause.push((name, from));
                        }
                    }
                }
                LazySym::WeakUndef(_) => {}
                LazySym::Common(name) => {
                    lazy.raise_state(m.h, m.c, name.len(), COMMON_DEF);
                    queue.push((m.h, m.c, name.len() as u32, true));
                    if want_why {
                        cause.push((name, from));
                    }
                }
                LazySym::Def(name) => {
                    lazy.raise_state(m.h, m.c, name.len(), WEAK_DEF);
                }
                LazySym::StrongDef(name) => {
                    lazy.raise_state(m.h, m.c, name.len(), REAL_DEF);
                }
            }
        }
    };

    // Parallel eager pass: probe the lazy table with each global's
    // precomputed hashes; misses (almost everything) contribute nothing.
    // Hits collect a definition-state entry or a queue seed, in symbol
    // order per file.
    struct FileSeed {
        defs: Vec<(u64, u64, u32, u8)>,
        seeds: Vec<QueueEntry>,
        /// Lockstep with `seeds`, and only under --why-extract.
        names: Vec<&'static [u8]>,
    }
    let lazy_ref = &lazy;
    let per_file: Vec<FileSeed> = files
        .par_iter()
        .map(|file| {
            let mut defs = Vec::new();
            let mut seeds = Vec::new();
            let mut names: Vec<&'static [u8]> = Vec::new();
            match file.extraction_view() {
                ExtractionView::Object(obj) => {
                    let fg = obj.first_global.min(obj.symbols.len());
                    // Reject on the keyed identity hash before touching
                    // anything else about the symbol.
                    //
                    // This pass is the extraction phase's dominant cost on a
                    // link with a modest archive corpus, and it is bound by
                    // memory, not cores — `extract` runs at x3.4 cpus on the
                    // mold self-link against x13.9 for `write` on the same
                    // link. It used to walk `symbols[fg..]` and `gsym_meta`
                    // together, which is two 24-byte-per-global streams; the
                    // Bloom then cleared virtually every one of them (62,376
                    // globals against a 2,202-name lazy space), so the `Sym`
                    // half was fetched for nothing almost every time.
                    //
                    // Driving the loop off `gsym_meta` and indexing `symbols`
                    // only on a Bloom hit drops that second stream entirely.
                    // `find` re-checks the Bloom, so a false positive costs
                    // one extra cached load and the outcome is unchanged.
                    //
                    // Measured on the mold self-link, cachegrind, matched
                    // plain builds, output byte-identical:
                    //
                    //   Ir         509,152,372 -> 505,604,466   -0.70%
                    //   D refs     205,121,413 -> 203,003,430   -1.03%
                    //   D1 misses   11,835,805 ->  11,782,384   -0.45%
                    //   LLd misses   6,553,325 ->   6,558,694   +0.08%
                    //
                    // Strictly less work, but do not expect it on a clock:
                    // the eliminated loads were hitting L2/L3, not DRAM,
                    // which is why LL is flat. It is under this machine's
                    // wall-clock resolution — an A/B put extract at 1.044
                    // with the untouched `layout` control at 1.036.
                    let metas = obj.gsym_meta_all();
                    macro_rules! record_hit {
                        ($sym:expr, $name:expr, $h:expr, $c:expr) => {
                            if $sym.is_undef() {
                                if $sym.binding() != STB_WEAK {
                                    seeds.push(($h, $c, $name.len() as u32, false));
                                    if want_why {
                                        names.push($name);
                                    }
                                }
                            } else if $sym.is_common() {
                                defs.push(($h, $c, $name.len() as u32, COMMON_DEF));
                                seeds.push(($h, $c, $name.len() as u32, true));
                                if want_why {
                                    names.push($name);
                                }
                            } else {
                                let state = if $sym.binding() == STB_WEAK {
                                    WEAK_DEF
                                } else {
                                    REAL_DEF
                                };
                                defs.push(($h, $c, $name.len() as u32, state));
                            }
                        };
                    }
                    if wrap_rename.is_empty() {
                        // Preserve the ordinary hot path exactly: most names
                        // die at the Bloom before fetching Sym or the string
                        // table, and no --wrap branch rides this loop.
                        for i in 0..obj.symbols.len() - fg {
                            let c0 = match metas.get(i) {
                                Some(m) => m.c,
                                None => obj.sym_name_hashed2_at(fg + i).2,
                            };
                            if !lazy_ref.may_contain(c0) {
                                continue;
                            }
                            let sym = &obj.symbols[fg + i];
                            let (name, h, c) = obj.sym_name_hashed2_at(fg + i);
                            if lazy_ref.find(h, c, name.len()).is_none() {
                                continue;
                            }
                            record_hit!(sym, name, h, c);
                        }
                    } else {
                        // Wrapped undefineds must be renamed before the Bloom:
                        // the original name may miss while the member-defining
                        // name hits.
                        for i in 0..obj.symbols.len() - fg {
                            let sym = &obj.symbols[fg + i];
                            let (mut name, mut h, mut c) = obj.sym_name_hashed2_at(fg + i);
                            if sym.is_undef()
                                && let Some(&renamed) = wrap_rename.get(name)
                            {
                                name = renamed;
                                h = name_hash(renamed);
                                c = name_confirm(renamed);
                            }
                            if !lazy_ref.may_contain(c) || lazy_ref.find(h, c, name.len()).is_none()
                            {
                                continue;
                            }
                            record_hit!(sym, name, h, c);
                        }
                    }
                }
                // DSO definitions satisfy references without pulling archive
                // members (same tier ordering as GNU/mold in the common case).
                ExtractionView::Summary {
                    syms,
                    meta,
                    lazy: false,
                    ..
                } => {
                    debug_assert_eq!(syms.len(), meta.len());
                    for (sym, m) in syms.iter().zip(meta) {
                        // --wrap, as the object path above already does it: an
                        // undefined reference has to be probed under the name
                        // it will actually resolve to. Without this an eager IR
                        // object's reference never finds the member defining
                        // its wrapper, nor the one defining the original
                        // behind `__real_`, and the member stays unextracted
                        // until the plugin's output references a symbol that
                        // is no longer anywhere in the link.
                        if !wrap_rename.is_empty()
                            && let LazySym::StrongUndef(name) = *sym
                            && let Some(&renamed) = wrap_rename.get(name)
                        {
                            let (h, c) = (name_hash(renamed), name_confirm(renamed));
                            if lazy_ref.find(h, c, renamed.len()).is_some() {
                                seeds.push((h, c, renamed.len() as u32, false));
                                if want_why {
                                    names.push(renamed);
                                }
                            }
                            continue;
                        }
                        let (name, state, upgrade) = match *sym {
                            LazySym::StrongUndef(name) => (name, NO_DEF, false),
                            LazySym::WeakUndef(_) => continue,
                            LazySym::Common(name) => (name, COMMON_DEF, true),
                            LazySym::Def(name) => (name, WEAK_DEF, false),
                            LazySym::StrongDef(name) => (name, REAL_DEF, false),
                        };
                        if lazy_ref.find(m.h, m.c, name.len()).is_none() {
                            continue;
                        }
                        match *sym {
                            LazySym::StrongUndef(_) => {
                                seeds.push((m.h, m.c, name.len() as u32, false));
                                if want_why {
                                    names.push(name);
                                }
                            }
                            LazySym::Common(_) => {
                                defs.push((m.h, m.c, name.len() as u32, state));
                                seeds.push((m.h, m.c, name.len() as u32, upgrade));
                                if want_why {
                                    names.push(name);
                                }
                            }
                            LazySym::Def(_) | LazySym::StrongDef(_) => {
                                defs.push((m.h, m.c, name.len() as u32, state));
                            }
                            LazySym::WeakUndef(_) => unreachable!(),
                        }
                    }
                }
                ExtractionView::Dso(dso) => {
                    for name in dso.defs.keys() {
                        let h = name_hash(name);
                        let c = name_confirm(name);
                        if lazy_ref.find(h, c, name.len()).is_some() {
                            defs.push((h, c, name.len() as u32, REAL_DEF));
                        }
                    }
                }
                ExtractionView::Summary { lazy: true, .. } => {}
            }
            debug_assert!(!want_why || names.len() == seeds.len());
            FileSeed { defs, seeds, names }
        })
        .collect();
    xmark("seed_pass");

    // Definition state is over exactly the lazy-defined namespace: eager
    // definitions were filtered through this table, and every definition an
    // extracted member can add was used to build it. Store the max-merged
    // state in the existing entry instead of allocating and probing a second
    // hash table for the same key. The fold commutes
    // (NO < WEAK < COMMON < REAL), so file order remains irrelevant here.
    for fs in &per_file {
        for &(h, c, len, state) in &fs.defs {
            lazy.raise_state(h, c, len as usize, state);
        }
    }
    xmark("shards_build");

    // Pre-filter the seeds against the eager definition state — dropping is
    // only sound when no later state transition could revive the seed;
    // states only grow, so a reference seed (needs NO_DEF) is dead once any
    // definition exists and an upgrade seed (needs exactly COMMON at pop
    // time) is dead only at REAL. Everything kept is re-checked at pop time,
    // so drain-time transitions behave identically. Queue seeds in
    // (file, symbol) order — the order the extraction outcome depends on.
    for (fi, fs) in per_file.iter().enumerate() {
        for (si, &(h, c, len, upgrade)) in fs.seeds.iter().enumerate() {
            let state = lazy
                .state_and_members(h, c, len as usize)
                .map_or(NO_DEF, |(state, _, _)| state);
            let keep = if upgrade {
                state != REAL_DEF
            } else {
                state == NO_DEF
            };
            if keep {
                queue.push((h, c, len, upgrade));
                if want_why {
                    cause.push((fs.names[si], fi as u32));
                }
            }
        }
    }
    drop(per_file);

    // The scope's spawns are the pipeline: each extracted member's full parse
    // starts here and is joined at scope exit, so it overlaps the rest of the
    // drain rather than following it. A link with no archive members never
    // enters the scope — on such a link (W5: 301 objects, no .a) the scope and
    // slot table were pure overhead, measured at +7% before this guard.
    macro_rules! drain_loop {
        ($spawn:expr) => {{
            let mut queue_head = 0usize;
            while queue_head < queue.len() {
                let (h, c, len, upgrade) = queue[queue_head];
                queue_head += 1;
                let Some((state, any_member, real_member)) =
                    lazy.state_and_members(h, c, len as usize)
                else {
                    continue;
                };
                let member = if upgrade {
                    if state != COMMON_DEF {
                        continue;
                    }
                    real_member
                } else {
                    if state != NO_DEF {
                        continue;
                    }
                    any_member
                };
                if member != NO_MEMBER && !live[member as usize] {
                    let m = member as usize;
                    live[m] = true;
                    if let Some(records) = why.as_deref_mut() {
                        let (symbol, referrer) = cause[queue_head - 1];
                        records.push(WhyExtract {
                            member,
                            referrer,
                            symbol,
                        });
                    }
                    if let ExtractionView::Summary {
                        syms,
                        name: mname,
                        data,
                        lazy: true,
                        ..
                    } = files[m].extraction_view()
                    {
                        scan(
                            syms,
                            lazy_meta[m].0,
                            &mut lazy,
                            &mut queue,
                            &mut cause,
                            member,
                        );
                        ($spawn)(m, mname, data);
                    }
                }
            }
        }};
    }
    match pre {
        Some(p) => rayon::scope(|sc| {
            // Only members big enough to be worth a task. A spawn is ~3 us
            // of scheduling; a small archive member parses in less than that,
            // so spawning every one cost 0.30 ms on the mold self-link to
            // overlap a 0.13 ms materialize — a net loss. Rust CGU objects
            // with debug info are far above this line, C++ archive members
            // mostly below it, and anything skipped is simply parsed by
            // `materialize` as before (its fallback handles unfilled slots).
            // Engage only once the extracted volume is clearly worth
            // overlapping. A spawn plus the scope's join is a few us; a link
            // that pulls a couple of MB out of its archives has less parse
            // work in total than the scheduling would cost. Measured live
            // volumes: musl 29 members / 0.04 MB, the mold self-link 59 / 2.0
            // MB, a debug Rust link 753 / 98 MB. The first two never cross
            // the line and pay nothing; the third crosses almost at once.
            // Members marked before the threshold are simply parsed by
            // `materialize` as before — the slot fallback makes partial
            // filling correct by construction.
            const SPAWN_AFTER_BYTES: usize = 8 << 20;
            const MIN_SPAWN_MEMBER_BYTES: usize = 4 << 10;
            let mut nlive = 0usize;
            let mut bytes = 0usize;
            drain_loop!(|mi, mname, data: &'static [u8]| {
                nlive += 1;
                bytes += data.len();
                if bytes >= SPAWN_AFTER_BYTES && data.len() >= MIN_SPAWN_MEMBER_BYTES {
                    sc.spawn(move |_| {
                        if let Some(obj) = p.fill(mi, mname, data)
                            && let Some(analyze) = on_parsed
                        {
                            analyze(mi, obj);
                        }
                    });
                }
            });
            if xdbg {
                eprintln!(
                    "extract.live_members: {nlive} members, {:.1} MB",
                    bytes as f64 / 1e6
                );
            }
        }),
        None => drain_loop!(|_mi, _n, _d| {}),
    }
    xmark("drain");
    live
}
