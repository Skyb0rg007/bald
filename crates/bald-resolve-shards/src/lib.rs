//! Parallel final ELF symbol resolution.
use anyhow::{Result, bail};
use bald_cardinality::Cardinality;
use bald_elf_types::{SHF_TLS, STB_WEAK, STT_NOTYPE, STT_TLS};
use bald_error::implementation::{integer_context as int_context, integer_context_message as int_context_message};
use bald_input_name::NameHashKeys;
use bald_input_storage::{ArenaAlloc, LinkStorage};
use bald_input_types::{FileId, FileRef, GlobalId, InputSymbolId};
use bald_parallel_write::{SharedMut, assume_init_prefix, prefetch_ahead};
use bald_resolve_occ::{FileOccurrences, Occ, OccName, WrappedOccurrence};
use bald_resolve_shard_state::undefined::{Declaration, UndefinedTypes};
use bald_resolve_shard_state::{LOCAL_MASK, ShardGlobalId, ShardOut, UnrebasedPositionalHistory};
use bald_resolve_types::{
    Definition, Global, NSHARDS, RANK_COMMON, RANK_STRONG, RANK_UNDEF, RANK_WEAK, Shard, ShardEntry, StrongReference,
    TLS_PLAIN_REFERENCE, TLS_REFERENCE, UniqueState, merge_visibility, name_confirm, name_hash, shard_of_hash,
};
use bald_wrap_rename::build_wrap_rename_mode;
use rayon::prelude::*;
use std::sync::atomic::{AtomicU8, Ordering};
pub struct Phase1<'link> {
    per_file: Vec<FileOccurrences<'link>>,
    wrapped: Vec<Vec<WrappedOccurrence<'link>>>,
    distinct: Option<[usize; NSHARDS]>,
    real_bindings: rustc_hash::FxHashMap<Vec<u8>, bool>,
    /// Per file, the shards holding an occurrence without a key.
    unkeyed: Vec<u16>,
    /// The archive-name table's partition (`LazyTable::key_ranges`) and,
    /// per name index below its end, whether an occurrence holds the name.
    keyed: Option<KeyedNames<'link>>,
}
/// A shard's key words: (first word, each word's base, each word's bits).
type KeyWords<'a> = Vec<(usize, &'a mut [u32], &'a mut [u64])>;
struct KeyedNames<'link> {
    ranges: &'link [usize],
    seen: Box<[AtomicU8]>,
}
const SKETCH_REGISTERS: usize = 512;
struct NameSketches(Box<[AtomicU8]>);
impl NameSketches {
    fn new() -> Self {
        Self((0..NSHARDS * SKETCH_REGISTERS).map(|_| AtomicU8::new(0)).collect())
    }
    #[inline]
    fn insert(&self, shard: usize, confirm: u64) {
        let (index, value) = Cardinality::register_of(confirm);
        let register = &self.0[shard * SKETCH_REGISTERS + index];
        if register.load(Ordering::Relaxed) < value {
            register.fetch_max(value, Ordering::Relaxed);
        }
    }
    fn estimates(&self) -> [usize; NSHARDS] {
        std::array::from_fn(|shard| {
            let registers = &self.0[shard * SKETCH_REGISTERS..][..SKETCH_REGISTERS];
            Cardinality::from_registers(std::array::from_fn(|i| registers[i].load(Ordering::Relaxed))).capacity()
        })
    }
}
/// Each file's occurrences are counting-sorted by shard into a single
/// slice, with `offsets[s]..offsets[s+1]` delimiting shard `s`'s bucket.
/// Occurrences stay in symbol order within a bucket and shards visit files
/// in command-line order, so the resolution outcome is bit-for-bit
/// identical to a single-list scan.
pub fn resolve_phase1<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    wrap: &[String],
    lld: bool,
    keyed_numbering: bool,
) -> Result<Phase1<'link>> {
    let name_hash_keys = storage.name_hash().keys();
    // --wrap redirects undefined references only: `sym` -> `__wrap_sym`,
    // `__real_sym` -> `sym`. LinkStorage retains the derived names for the
    // symbol-name lifetime.
    let wrap_rename = build_wrap_rename_mode(storage, wrap, lld);
    // Sampled candidates only: the exact lookup below confirms the name.
    let renamed = bald_name_routes::Routes::new(wrap_rename.iter().map(|(name, _)| (*name, 0)));
    // Establish representation bounds before the parallel counting/scatter.
    u32::try_from(files.len()).map_err(|e| int_context(e, "regular input-file count exceeds u32"))?;
    let mut occurrences = 0usize;
    for obj in files {
        u32::try_from(obj.symbols.len()).map_err(|conversion_error| {
            int_context_message(conversion_error, format!("{}: symbol count exceeds u32", obj.name))
        })?;
        let global_count = obj.symbols.len() - obj.first_global.min(obj.symbols.len());
        if obj.gsym_meta_all().len() != global_count {
            bail!("{}: global-symbol metadata count is inconsistent", obj.name);
        }
        occurrences += global_count;
    }
    // Extraction's archive-name table, kept for the link, and the keys its
    // final selection resolved each lazy member's global rows to. Every
    // occurrence of a name the table holds carries the name's key: rows
    // without one probe the table here, per file and in parallel.
    let table = bald_resolve_name_keys::table(storage);
    let key_bound = table.map_or(0, bald_resolve_lazy_table::LazyTable::name_key_bound);
    let file_keys = bald_resolve_name_keys::rows(
        storage,
        files.iter().map(|obj| (obj.gsym_meta.as_ptr() as usize, obj.gsym_meta.len())),
    )
    .filter(|&(bound, _)| bound == key_bound)
    .map_or_else(Vec::new, |(_, keys)| keys);
    let file_keys = &file_keys;
    // Only a partitioned table's names are numbered by key: each resolution
    // shard owns whole ranges of them. Names added past the partition
    // (version aliases) and all names of small links go unkeyed, and so do
    // all names when keys do not pay (measured; numbering by first
    // occurrence costs the same, and the restructured walk wins either way):
    // - the caller asks (`keyed_numbering`: shared outputs look up their
    //   exports by name, slower through the larger table);
    // - the table filters definitions: it holds an unqueried one when the
    //   filter's per-link random hash lets it through, so its names, and
    //   so their numbering, would differ from run to run;
    // - more than an eighth of the occurrences (objects' globals) have no
    //   member row, and each would probe the table for its key.
    let rowed: usize = file_keys.iter().flatten().map(|rows| rows.len()).sum();
    let ranges = table
        .filter(|table| !table.filters_definitions())
        .filter(|_| keyed_numbering && (occurrences - rowed.min(occurrences)) * 8 <= occurrences)
        .and_then(bald_resolve_lazy_table::LazyTable::key_ranges)
        .filter(|ranges| ranges.len() > NSHARDS && (ranges.len() - 1).is_power_of_two());
    let partition_end = ranges.map_or(0, |ranges| ranges[ranges.len() - 1]);
    let keyed = ranges.map(|ranges| KeyedNames {
        ranges,
        seen: (0..partition_end).into_par_iter().map(|_| AtomicU8::new(0)).collect(),
    });
    let seen: &[AtomicU8] = keyed.as_ref().map_or(&[], |keyed| &keyed.seen);
    // Without keys, every name goes in a shard map: size each from a
    // sketch of its distinct names.
    let sketches = (partition_end == 0 && bald_performance_policy::symbols::PRODUCTION.sketch_shard_names(occurrences))
        .then(NameSketches::new);
    let sketches = sketches.as_ref();
    let key_of = |keys: Option<&[usize]>, row: usize, (hash, confirm, len): (u64, u64, usize)| -> u32 {
        // An empty name is never keyed, so its occurrences agree.
        if len == 0 || partition_end == 0 {
            return 0;
        }
        let key = match keys.map(|keys| keys[row] >> 2).filter(|&key| key != 0) {
            Some(key) => key,
            None => table.and_then(|table| table.entry(hash, confirm, len)).map_or(0, |entry| entry.key()),
        };
        match seen.get(key.wrapping_sub(1)) {
            Some(cell) => {
                // Test first: most names occur more than once, and a line
                // only read stays shared between cores.
                if cell.load(Ordering::Relaxed) == 0 {
                    cell.store(1, Ordering::Relaxed);
                }
                key as u32
            }
            None => 0,
        }
    };
    let collect_occurrences = |(file_idx, obj): (usize, &FileRef<'link>)| {
        let keys = file_keys.get(file_idx).copied().flatten();
        storage.with_arena(|arena| {
            let fg = obj.first_global.min(obj.symbols.len());
            let n = obj.symbols.len() - fg;
            let metas = obj.gsym_meta_all();
            if wrap_rename.is_empty() {
                let mut counts = [0u32; NSHARDS];
                if let Some(sketches) = sketches {
                    for m in metas {
                        let shard = shard_of_hash(m.h);
                        counts[shard] += 1;
                        sketches.insert(shard, m.c);
                    }
                } else {
                    for m in metas {
                        counts[shard_of_hash(m.h)] += 1;
                    }
                }
                let offsets = shard_offsets(&counts);
                let mut cursor = offsets;
                let sorted = arena.slice_sparse_prefault::<Occ>(n);
                let mut unkeyed = 0u16;
                for (i, m) in metas.iter().enumerate() {
                    let p = cursor[shard_of_hash(m.h)] as usize;
                    cursor[shard_of_hash(m.h)] += 1;
                    let key = key_of(keys, i, (m.h, m.c, m.len as usize));
                    unkeyed |= u16::from(key == 0) << shard_of_hash(m.h);
                    sorted[p].write(Occ::original((fg + i) as u32, m.len, m.c, key));
                }
                // SAFETY: the per-shard counts partition `0..n`, and the
                // second metadata walk advances one matching cursor per row.
                let sorted = unsafe { assume_init_prefix(sorted, sorted.len()) };
                // SAFETY: metadata teardown drops owned containers without reading borrowed input.
                return ((sorted, &*unsafe { arena.boxed_borrowed(offsets) }), (Vec::new(), unkeyed));
            }
            // --wrap is the only case whose final route differs from the
            // parse-time metadata. Record just those exceptional rows while
            // counting; the ordinary rows still scatter directly from
            // `metas`, so this path also needs no all-symbol scratch table.
            let mut wrapped = Vec::new();
            let mut counts = [0u32; NSHARDS];
            for (i, m) in metas.iter().enumerate() {
                let sym_idx = fg + i;
                let mut hash = m.h;
                let mut confirm = m.c;
                // The parse-time length and route sample reject nearly every
                // name before its symbol or strtab line is read.
                if m.len != 0 && renamed.sampled(m.len, m.h) && obj.symbols[sym_idx].is_undef() {
                    let sym = &obj.symbols[sym_idx];
                    // SAFETY: a non-zero `m.len` means `c_str_hash2` bounded the NUL
                    // scan inside the immutable `strtab`. A zero length (out of range)
                    // is skipped; no `--wrap` name is empty.
                    let name = unsafe {
                        obj.strtab.get_unchecked(sym.st_name as usize..sym.st_name as usize + m.len as usize)
                    };
                    if let Some(&renamed) = wrap_rename.get(name) {
                        hash = name_hash(renamed);
                        confirm = name_confirm(name_hash_keys, renamed);
                        wrapped.push(WrappedOccurrence { sym: sym_idx as u32, name: renamed, hash, confirm });
                    }
                }
                counts[shard_of_hash(hash)] += 1;
                if let Some(sketches) = sketches {
                    sketches.insert(shard_of_hash(hash), confirm);
                }
            }
            let offsets = shard_offsets(&counts);
            let mut cursor = offsets;
            let sorted = arena.slice_sparse_prefault::<Occ>(n);
            let mut next_wrapped = wrapped.iter().enumerate().peekable();
            let mut unkeyed = 0u16;
            for (i, m) in metas.iter().enumerate() {
                let sym = (fg + i) as u32;
                let (occ, hash) = match next_wrapped.peek().copied() {
                    Some((wrapped_index, wrapped)) if wrapped.sym == sym => {
                        // `peek` just proved that advancing yields this row.
                        let _ = next_wrapped.next();
                        let key = key_of(None, 0, (wrapped.hash, wrapped.confirm, wrapped.name.len()));
                        (Occ::wrapped(sym, wrapped_index as u32, key), wrapped.hash)
                    }
                    _ => (Occ::original(sym, m.len, m.c, key_of(keys, i, (m.h, m.c, m.len as usize))), m.h),
                };
                let p = cursor[shard_of_hash(hash)] as usize;
                cursor[shard_of_hash(hash)] += 1;
                unkeyed |= u16::from(occ.key() == 0) << shard_of_hash(hash);
                sorted[p].write(occ);
            }
            // SAFETY: the per-shard counts partition `0..n`, and every
            // metadata row advances exactly one matching cursor.
            let sorted = unsafe { assume_init_prefix(sorted, sorted.len()) };
            // SAFETY: metadata teardown drops owned containers without reading borrowed input.
            ((sorted, &*unsafe { arena.boxed_borrowed(offsets) }), (wrapped, unkeyed))
        })
    };
    let per_file: Vec<_> = if rayon::current_num_threads() == 1 {
        files.iter().enumerate().map(collect_occurrences).collect()
    } else {
        files.par_iter().enumerate().map(collect_occurrences).collect()
    };
    let (per_file, rest): (Vec<_>, Vec<(Vec<WrappedOccurrence>, u16)>) = per_file.into_iter().unzip();
    let (wrapped, unkeyed): (Vec<_>, Vec<u16>) = rest.into_iter().unzip();
    // Every undefined `__real_` spelling of a wrapped name was renamed above.
    let originals: rustc_hash::FxHashSet<&[u8]> = wrap.iter().map(|name| name.as_bytes()).collect();
    let mut real_bindings = rustc_hash::FxHashMap::default();
    for (obj, renamed) in files.iter().zip(&wrapped) {
        for occurrence in renamed {
            let symbol = &obj.symbols[occurrence.sym as usize];
            if let Some(original) = obj.sym_name(symbol).strip_prefix(b"__real_")
                && originals.contains(original)
            {
                *real_bindings.entry(original.to_vec()).or_insert(false) |= symbol.binding() != STB_WEAK;
            }
        }
    }
    let distinct = sketches.map(NameSketches::estimates);
    Ok(Phase1 { per_file, wrapped, distinct, real_bindings, unkeyed, keyed })
}
/// Prefix sums of per-shard counts: shard `s` owns `offsets[s]..offsets[s + 1]`.
#[inline]
fn shard_offsets(counts: &[u32; NSHARDS]) -> [u32; NSHARDS + 1] {
    let mut offsets = [0u32; NSHARDS + 1];
    for s in 0..NSHARDS {
        offsets[s + 1] = offsets[s] + counts[s];
    }
    offsets
}
/// Record the history a new winner displaces from `g`.
fn record_displaced(history: &mut Vec<UnrebasedPositionalHistory>, g: &Global<'_>, global: ShardGlobalId) {
    match g.rank {
        RANK_UNDEF => {
            if let Some(StrongReference::File(file)) = g.strong_ref() {
                history.push(UnrebasedPositionalHistory::Demand { global, file });
            }
        }
        RANK_WEAK => {
            let Definition::Section(definition) = g.def else { unreachable!("weak winner is a section definition") };
            history.push(UnrebasedPositionalHistory::WeakDefinition { global, file: definition.file });
        }
        RANK_COMMON => history.push(UnrebasedPositionalHistory::CommonDefinition { global }),
        _ => {}
    }
}
/// Resolution state at the phase2/merge boundary. Every OBJECT-file
/// definition is final here — the finish tail only refines undefined
/// names into DSO imports, linker-defined values, or --defsym absolutes,
/// none of which is a section definition — so a gc mark can resolve its
/// section targets from this view while `resolve_finish` runs.
pub struct ResolveMid<'link> {
    pub name_hash_keys: &'link NameHashKeys,
    /// Every global, in its final place; capacity is left for later names.
    pub globals: Vec<Global<'link>>,
    pub shard_out: Vec<ShardOut<'link>>,
    pub file_globals: Vec<&'link mut [GlobalId]>,
    pub errors: Vec<bald_args_diagnostics::ResolveError>,
    /// The globals of names the archive-name table holds; the shard maps
    /// hold the other names.
    pub keyed: Option<bald_resolve_names::KeyedNames<'link>>,
}
impl ResolveMid<'_> {
    /// The phase-2 definition of `symbols[first_global + local_idx]` of `file`.
    #[inline]
    pub fn peek_def(&self, file: usize, local_idx: usize) -> &Definition {
        &self.globals[self.file_globals[file][local_idx].index()].def
    }
    /// The global `peek_def` reads.
    #[inline]
    pub fn def_slot(&self, file: usize, local_idx: usize) -> usize {
        self.file_globals[file][local_idx].index()
    }

    /// Phase-2 lookup by name. Section definitions are final; anything else
    /// may still be refined by the finish tail.
    pub fn lookup_def(&self, name: &[u8]) -> Option<&Definition> {
        self.lookup_global(name).map(|g| &g.def)
    }

    /// The complete phase-2 global named `name`, before script overrides.
    pub fn lookup_global(&self, name: &[u8]) -> Option<&Global<'_>> {
        let hash = name_hash(name);
        let confirm = name_confirm(self.name_hash_keys, name);
        if let Some(keyed) = &self.keyed
            && let Some(global) = keyed.find(hash, confirm, name.len())
        {
            return Some(&self.globals[global as usize]);
        }
        let shard = &self.shard_out[shard_of_hash(hash)];
        let entry = shard.map.find(confirm, |entry| entry.matches(confirm, name.len()))?;
        Some(&self.globals[entry.global_index() as usize])
    }
}

/// A tentative definition's alignment, from its `st_value`. GNU ld rounds
/// one that is not a power of two up to the next (`bfd_log2`); lld rejects it.
fn common_align(value: u64) -> u64 {
    value.max(1).checked_next_power_of_two().unwrap_or(1 << 63)
}

/// Phases 1–2 of resolution: every object-file definition decided, the
/// per-file tables written shard-encoded. `resolve_finish` holds the rest
/// so a gc mark can run concurrently with it.
pub struct ResolvePolicy<'a> {
    pub relocatable: bool,
    pub allow_multiple_def: bool,
    pub duplicate_warnings: Option<&'a bald_args_diagnostics::Diagnostics>,
    pub lld_duplicates: bool,
    pub demangle: bool,
}

pub fn resolve_mid<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    phase1: Phase1<'link>,
    policy: ResolvePolicy<'_>,
) -> ResolveMid<'link> {
    if !policy.relocatable && files.iter().any(|file| file.section_features.has_excluded(policy.lld_duplicates)) {
        resolve_mid_exclusions::<true>(storage, files, discarded, phase1, policy)
    } else {
        resolve_mid_exclusions::<false>(storage, files, discarded, phase1, policy)
    }
}

fn resolve_mid_exclusions<'link, const EXCLUDE: bool>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    discarded: &[Option<Vec<bool>>],
    phase1: Phase1<'link>,
    policy: ResolvePolicy<'_>,
) -> ResolveMid<'link> {
    let ResolvePolicy { relocatable: _, allow_multiple_def, duplicate_warnings, lld_duplicates, demangle } = policy;
    let name_hash_keys = storage.name_hash().keys();
    let Phase1 { per_file, wrapped, distinct, real_bindings, unkeyed, keyed } = phase1;

    // Each name belongs to one parallel shard. Walking occurrences in
    // (file, symbol) order preserves serial ELF precedence and duplicate
    // errors. Two passes: the first numbers each shard's names in the order
    // they first occur and writes the shard-local number per (file, symbol);
    // once every shard's count is known, the second applies the resolution
    // rules to `Global`s in their final places and rewrites each number as
    // its final `GlobalId`. Nothing is copied or renumbered afterwards.
    let serial = rayon::current_num_threads() == 1;
    let allocate_globals = |o: &FileRef<'link>| {
        storage.with_arena(|arena| arena.slice_zeroed::<u32>(o.symbols.len().saturating_sub(o.first_global)))
    };
    let mut file_globals: Vec<&'link mut [u32]> = if serial {
        files.iter().map(allocate_globals).collect()
    } else {
        files.par_iter().map(allocate_globals).collect()
    };
    // Each file slice is one retained allocation. Shards share its capability
    // but own disjoint symbol indices selected by the symbol-name hash.
    let fg_out: Vec<(SharedMut<'_, u32>, usize)> = file_globals
        .iter_mut()
        .zip(files)
        .map(|(slots, object)| (SharedMut::new(slots), object.first_global))
        .collect();
    let fg_out = &fg_out;
    // Keyed names are numbered by key: a shard's keyed names come first in
    // its region, in key order, and a key's number is the count of keyed
    // names before it in the shard's ranges. Per 64-key word: `word_bits`
    // marks the keys that occur and `word_bases` counts those before it.
    let words = keyed.as_ref().map_or(0, |keyed| keyed.seen.len() / bald_resolve_lazy_table::KEY_WORD);
    let mut word_bases: Vec<u32> = vec![0; words];
    let mut word_bits: Vec<u64> = vec![0; words];
    let mut owned: Vec<KeyWords<'_>> = (0..NSHARDS).map(|_| Vec::new()).collect();
    if let Some(keyed) = &keyed {
        let (mut bases_rest, mut bits_rest) = (word_bases.as_mut_slice(), word_bits.as_mut_slice());
        for (table_shard, range) in keyed.ranges.windows(2).enumerate() {
            let count = (range[1] - range[0]) / bald_resolve_lazy_table::KEY_WORD;
            let (bases, tail) = std::mem::take(&mut bases_rest).split_at_mut(count);
            bases_rest = tail;
            let (bits, tail) = std::mem::take(&mut bits_rest).split_at_mut(count);
            bits_rest = tail;
            owned[table_shard % NSHARDS].push((range[0] / bald_resolve_lazy_table::KEY_WORD, bases, bits));
        }
    }
    // SAFETY: phase 1's writers are done; AtomicU8 has u8's layout.
    let seen: &[u8] =
        keyed.as_ref().map_or(&[], |keyed| unsafe { &*(std::ptr::from_ref(&*keyed.seen) as *const [u8]) });
    // A name's identity without reading its symbol: confirm hash and length.
    let identity_of = |file_idx: usize, occ: &Occ| -> (u64, u32) {
        match occ.name() {
            OccName::Wrapped { index } => {
                let wrapped = &wrapped[file_idx][index];
                (wrapped.confirm, wrapped.name.len() as u32)
            }
            OccName::Original { len, confirm } => (confirm, len as u32),
        }
    };
    let name_of = |file_idx: usize, obj: &FileRef<'link>, occ: &Occ| -> (&'link [u8], u64) {
        // Rebuild the name slice from the strtab (phase 1 stored only its
        // length); --wrap renames live in the side list.
        match occ.name() {
            OccName::Wrapped { index } => {
                let wrapped = &wrapped[file_idx][index];
                debug_assert_eq!(wrapped.sym, occ.sym);
                (wrapped.name, wrapped.confirm)
            }
            OccName::Original { len: 0, confirm } => (b"", confirm),
            OccName::Original { len: name_len, confirm } => {
                let sym = &obj.symbols[occ.sym as usize];
                // SAFETY: a non-zero `occ.len` from `GsymMeta` means
                // `c_str_hash2` bounded the NUL scan inside the immutable
                // `strtab`; the zero case took the branch above.
                let name = unsafe { obj.strtab.get_unchecked(sym.st_name as usize..sym.st_name as usize + name_len) };
                (name, confirm)
            }
        }
    };
    // Number the shard's keyed names, then its unkeyed ones in the order
    // they first occur (file, symbol), after them.
    let number_shard = |(s, owned): (usize, KeyWords<'_>)| -> (u32, u32, Shard) {
        let mut keyed_count = 0u32;
        for (first_word, bases, bits) in owned {
            for (word, (base, bit)) in bases.iter_mut().zip(bits.iter_mut()).enumerate() {
                let at = (first_word + word) * bald_resolve_lazy_table::KEY_WORD;
                let mut packed = 0u64;
                for (byte, chunk) in
                    seen[at..at + bald_resolve_lazy_table::KEY_WORD].as_chunks::<8>().0.iter().enumerate()
                {
                    // Eight 0/1 bytes to eight bits, the first lowest.
                    let x = u64::from_le_bytes(*chunk);
                    packed |= (x.wrapping_mul(0x0102_0408_1020_4080) >> 56) << (byte * 8);
                }
                *base = keyed_count;
                *bit = packed;
                keyed_count += packed.count_ones();
            }
        }
        let reserve = distinct.map_or(0, |distinct| distinct[s]);
        let mut extra: Shard = Shard::with_capacity_in(reserve, ArenaAlloc::new(storage));
        let mut unkeyed_count = 0u32;
        for file_idx in 0..files.len() {
            if unkeyed[file_idx] & (1 << s) == 0 {
                continue;
            }
            let (occs, offsets) = &per_file[file_idx];
            for occ in &occs[offsets[s] as usize..offsets[s + 1] as usize] {
                if occ.key() != 0 {
                    continue;
                }
                let (confirm, len) = identity_of(file_idx, occ);
                let local = extra
                    .entry(confirm, |entry| entry.matches(confirm, len as usize), |entry| entry.table_hash())
                    .or_insert_with(|| {
                        unkeyed_count += 1;
                        ShardEntry::new(confirm, len, keyed_count + unkeyed_count - 1)
                    })
                    .get()
                    .global_index();
                occ.set_local(local);
            }
        }
        assert!(
            keyed_count as usize + unkeyed_count as usize <= LOCAL_MASK as usize + 1,
            "too many global symbols in one resolution shard"
        );
        (keyed_count, unkeyed_count, extra)
    };
    let numbered: Vec<(u32, u32, Shard)> = if serial {
        owned.into_iter().enumerate().map(number_shard).collect()
    } else {
        owned.into_par_iter().enumerate().map(number_shard).collect()
    };
    // Each word's base becomes the global of its first occurring key.
    if let Some(keyed) = &keyed {
        let mut shard_base = [0u32; NSHARDS];
        let mut sum = 0u32;
        for (shard, (keyed_count, unkeyed_count, _)) in numbered.iter().enumerate() {
            shard_base[shard] = sum;
            sum += keyed_count + unkeyed_count;
        }
        for (table_shard, range) in keyed.ranges.windows(2).enumerate() {
            let words = range[0] / bald_resolve_lazy_table::KEY_WORD..range[1] / bald_resolve_lazy_table::KEY_WORD;
            for base in &mut word_bases[words] {
                *base += shard_base[table_shard % NSHARDS];
            }
        }
    }
    let (word_bases, word_bits) = (&word_bases, &word_bits);
    let mut bases = [0u32; NSHARDS];
    let mut total = 0usize;
    for (shard, (keyed_count, unkeyed_count, _)) in numbered.iter().enumerate() {
        bases[shard] = u32::try_from(total).expect("global-symbol count exceeds u32");
        total += (keyed_count + unkeyed_count) as usize;
    }
    u32::try_from(total).expect("global-symbol count exceeds u32");
    // Room for the linker's own names, which resolution appends later.
    let mut globals: Vec<Global<'link>> = Vec::with_capacity(total + total / 64 + 4096);
    let mut regions: Vec<&mut [std::mem::MaybeUninit<Global<'link>>]> = Vec::with_capacity(NSHARDS);
    {
        let mut rest = &mut globals.spare_capacity_mut()[..total];
        for (keyed_count, unkeyed_count, _) in &numbered {
            let (region, tail) = std::mem::take(&mut rest).split_at_mut((keyed_count + unkeyed_count) as usize);
            regions.push(region);
            rest = tail;
        }
    }
    type Region<'r, 'link> = &'r mut [std::mem::MaybeUninit<Global<'link>>];
    let resolve_shard = |(s, ((_, _, mut map), region)): (usize, ((u32, u32, Shard), Region<'_, 'link>))| {
        let base = bases[s];
        // The shard's map of unkeyed names, now by global.
        for entry in map.iter_mut() {
            entry.rebase(base);
        }
        // Which globals the walk has initialized, at first occurrence.
        let mut ready = vec![0u64; region.len().div_ceil(64)];
        let mut initialized = 0usize;
        let region_len = region.len();
        let region_ptr = region.as_mut_ptr().cast::<Global<'link>>();
        let mut errors: Vec<bald_args_diagnostics::ResolveError> = Vec::new();
        let mut unique_sources = None;
        let mut saw_common = false;
        let mut positional_history = Vec::new();
        let mut tls_touched = Vec::new();
        let mut undefined_types = UndefinedTypes::default();
        let mut ahead = prefetch_ahead().then(|| bald_resolve_occ::Lookahead::new(files, &per_file, s));

        for (file_idx, obj) in files.iter().enumerate() {
            let (occs, offsets) = &per_file[file_idx];
            let occurrences = &occs[offsets[s] as usize..offsets[s + 1] as usize];
            if occurrences.is_empty() {
                continue;
            }
            let comdat_mask = discarded[file_idx].as_deref();
            let excludes = EXCLUDE && obj.section_features.has_excluded(lld_duplicates);
            let (slots, fg) = fg_out[file_idx];
            for occ in occurrences {
                if let Some(ahead) = &mut ahead {
                    ahead.step();
                }
                let sym_idx = occ.sym as usize;
                let sym = &obj.symbols[sym_idx];
                let idx = sym_idx - fg;
                let local = match occ.key() {
                    0 => occ.local(),
                    key => {
                        let index = key as usize - 1;
                        let word = index / bald_resolve_lazy_table::KEY_WORD;
                        let below = (1u64 << (index % bald_resolve_lazy_table::KEY_WORD)) - 1;
                        word_bases[word] + (word_bits[word] & below).count_ones() - base
                    }
                };
                // SAFETY: in bounds (parse validated the symbol index) and
                // disjoint: this (file, symbol)'s name belongs to this shard alone.
                unsafe { slots.write(idx, base + local) };
                let gidx = ShardGlobalId::from_u32(local);
                let (word, bit) = (gidx.index() / 64, 1u64 << (gidx.index() % 64));
                assert!(gidx.index() < region_len);
                if ready[word] & bit == 0 {
                    ready[word] |= bit;
                    let (name, _) = name_of(file_idx, obj, occ);
                    // SAFETY: in the region (checked above), and not yet
                    // initialized (its bit was clear).
                    unsafe { region_ptr.add(gidx.index()).write(Global::undefined(name)) };
                    initialized += 1;
                }
                // SAFETY: initialized (its bit is set), and this walk alone
                // reaches the region.
                let g = unsafe { &mut *region_ptr.add(gidx.index()) };
                let name = g.name();
                let excluded = excludes
                    && obj.sym_real_section(sym_idx).is_some_and(|section| {
                        obj.sections[section.index()].sh_flags & bald_elf_types::SHF_EXCLUDE != 0
                    });
                if sym.st_other & 0x80 != 0
                    && matches!(obj.e_machine, bald_elf_types::EM_AARCH64 | bald_elf_types::EM_RISCV)
                {
                    g.variant_cc = true;
                }

                // Visibility is independent of binding strength. Even a
                // weak declaration can constrain a strong definition,
                // regardless of which one appears first.
                let discarded_copy = excluded
                    || comdat_mask.is_some_and(|mask| obj.sym_real_section(sym_idx).is_some_and(|x| mask[x.index()]));
                let visibility = if lld_duplicates && matches!(occ.name(), OccName::Wrapped { .. }) {
                    0
                } else {
                    sym.st_other & 0x3
                };
                // Incoming DEFAULT cannot relax an existing constraint,
                // and is by far the common case. Keep both the Global
                // load and the merge work off that hot path.
                if visibility != 0
                    && !(!lld_duplicates
                        && !discarded_copy
                        && (allow_multiple_def || same_absolute(files, g.def, obj, sym_idx, false))
                        && g.rank == RANK_STRONG
                        && !sym.is_undef()
                        && !sym.is_common()
                        && sym.binding() != STB_WEAK)
                {
                    g.visibility = merge_visibility(g.visibility, visibility);
                }

                if sym.is_undef() {
                    // Visibility and variant conventions were merged above.
                    // Another plain NOTYPE reference cannot refine this state.
                    if sym.sym_type() == STT_NOTYPE && g.strong_ref().is_some() && g.tls & TLS_PLAIN_REFERENCE != 0 {
                        continue;
                    }
                    if sym.sym_type() == STT_TLS {
                        g.tls |= TLS_REFERENCE;
                        tls_touched.push(gidx.get());
                    } else {
                        g.tls |= TLS_PLAIN_REFERENCE;
                    }
                    undefined_types.observe(
                        lld_duplicates,
                        gidx.index(),
                        g,
                        Declaration {
                            file: FileId::from_usize_unchecked(file_idx),
                            symbol_type: sym.sym_type(),
                            weak: sym.binding() == STB_WEAK,
                        },
                    );
                    continue;
                }

                // A definition inside a discarded COMDAT group section does
                // not exist for resolution purposes; the winning group's
                // copy (identical by the ODR) defines the symbol instead.
                if excluded && sym.binding() == STB_WEAK {
                    if lld_duplicates || g.strong_ref().is_none() {
                        g.lost_copy = bald_resolve_types::LostCopy::Weak;
                    }
                    continue;
                }
                if discarded_copy {
                    // If the winning group does not define it too (an ODR
                    // violation), this file's own references are left
                    // pointing at nothing: count the lost definition as a
                    // reference, so an unresolved name is an error rather
                    // than a silent zero, as with ld, lld and mold. A
                    // weak copy is only a weak reference: GNU ld and lld
                    // bind other weak references to zero. Its own file's
                    // references are still refused, as GNU ld refuses
                    // them when the group lost to an LTO object that
                    // internalized the name.
                    if g.lost_copy == bald_resolve_types::LostCopy::None {
                        g.lost_copy = bald_resolve_types::LostCopy::Strong;
                    }
                    if sym.binding() == STB_WEAK {
                        g.lost_copy = bald_resolve_types::LostCopy::Weak;
                    } else if (lld_duplicates || excluded) && g.strong_ref().is_none() {
                        g.set_strong_ref(Some(StrongReference::File(FileId::from_usize_unchecked(file_idx))));
                        g.set_unresolved_type(sym.sym_type());
                    }
                    if lld_duplicates && sym.binding() == bald_elf_types::STB_GNU_UNIQUE {
                        g.lost_copy = bald_resolve_types::LostCopy::Unique;
                    }
                    if g.unresolved_type() == STT_NOTYPE {
                        g.set_unresolved_type(sym.sym_type());
                    }
                    continue;
                }

                // Defined symbols can carry references too: overriding
                // a weak definition must not change its addressing model.
                // Ordinary definitions keep TLS bookkeeping off this path.
                if sym.sym_type() == STT_TLS || g.tls & TLS_REFERENCE != 0 {
                    record_tls_definition(files, file_idx, sym_idx, g, gidx.get(), &mut tls_touched);
                }
                if sym.is_common() {
                    saw_common = true;
                    match g.rank {
                        RANK_STRONG => {} // real definition wins
                        RANK_WEAK if g.unique == UniqueState::SELECTED => {}
                        RANK_COMMON => {
                            // Merge tentative definitions: largest size, strictest alignment.
                            if let Definition::Common { size, align } = &mut g.def {
                                *size = (*size).max(sym.st_size);
                                *align = (*align).max(common_align(sym.st_value));
                            }
                        }
                        _ => {
                            record_displaced(&mut positional_history, g, gidx);
                            g.def = Definition::Common { size: sym.st_size, align: common_align(sym.st_value) };
                            g.set_unresolved_type(sym.sym_type());
                            g.rank = RANK_COMMON;
                        }
                    }
                    continue;
                }

                let weak = sym.binding() == STB_WEAK;
                let unique = lld_duplicates && sym.binding() == bald_elf_types::STB_GNU_UNIQUE;
                if g.rank == RANK_UNDEF {
                    record_displaced(&mut positional_history, g, gidx);
                    g.def = Definition::Section(InputSymbolId::from_usize_unchecked(file_idx, sym_idx));
                    g.unique = if unique { UniqueState::SELECTED } else { UniqueState::NONE };
                    g.rank = if weak || unique { RANK_WEAK } else { RANK_STRONG };
                    continue;
                }
                // An ordinary UNIQUE loses to the selected WEAK in arrival order.
                // Only extracted archive members can reverse that weak ordering.
                if unique
                    && g.rank == RANK_WEAK
                    && g.unique != UniqueState::SELECTED
                    && obj.origin.extraction_order() == 0
                    && !matches!(g.def, Definition::Section(previous) if obj.origin.loaded_before(files[previous.file.index()].origin))
                {
                    if g.unique == UniqueState::NONE {
                        g.unique = UniqueState::lost(file_idx);
                    }
                    continue;
                }
                let rank = if weak || unique { RANK_WEAK } else { RANK_STRONG };
                let previous_unique = (unique || (lld_duplicates && rank == RANK_STRONG))
                    && matches!(g.rank, RANK_WEAK | RANK_COMMON)
                    && (g.unique == UniqueState::SELECTED || (g.unique.is_lost() && !(unique && g.rank == RANK_WEAK)));
                let unique_collision = (unique && g.rank == RANK_STRONG) || previous_unique;
                if (rank == RANK_STRONG && g.rank == RANK_STRONG || unique_collision)
                    && !(allow_multiple_def && unique_collision && (rank > g.rank || (unique && g.rank == RANK_COMMON)))
                {
                    if allow_multiple_def
                        || (lld_duplicates && real_bindings.get(g.name()) == Some(&false))
                        || (!lld_duplicates
                            && (just_section(obj, sym_idx)
                                || matches!(g.def, Definition::Section(previous) if just_section(files[previous.file.index()], previous.sym.index()))))
                        || same_absolute(files, g.def, obj, sym_idx, lld_duplicates)
                        || lld_duplicates && bald_resolve_shard_state::glibc_thunk_duplicate(files, g.def, obj, sym_idx)
                    {
                        continue; // keep the first definition, ignore the rest
                    }
                    let prev = if previous_unique && g.unique.is_lost() {
                        g.unique.lost_file().map_or_else(
                            || {
                                unique_sources.get_or_insert_with(|| {
                                    bald_resolve_shard_state::unique_sources(files, discarded, &per_file, &wrapped, s)
                                })[name]
                            },
                            |file| files[file].name,
                        )
                    } else {
                        g.def.section().map_or("<internal>", |r| files[r.file.index()].name)
                    };
                    let report = format!(
                        "duplicate symbol: {}\n>>> defined in {}\n>>> defined in {}",
                        bald_args_diagnostics::symbol_name(name, demangle, lld_duplicates),
                        prev,
                        obj.name
                    );
                    if let Some(diagnostics) = duplicate_warnings {
                        let _ = bald_elf_error_policy::report(
                            Some(diagnostics),
                            lld_duplicates,
                            anyhow::Error::msg(report),
                        );
                    } else {
                        errors.push(bald_args_diagnostics::ResolveError::new(
                            bald_args_diagnostics::ResolveErrorKind::Duplicate,
                            report,
                        ));
                    }
                    continue;
                }
                let earlier_weak = rank == RANK_WEAK
                    && g.rank == RANK_WEAK
                    && matches!(g.def, Definition::Section(previous) if {
                        let previous = files[previous.file.index()];
                        obj.origin.loaded_before(previous.origin)
                    });
                if unique && g.rank == RANK_WEAK && !earlier_weak && g.unique == UniqueState::NONE {
                    g.unique = UniqueState::lost(file_idx);
                }
                // UNIQUE ties WEAK in arrival order but outranks COMMON.
                // A scalar rank cannot express both relations.
                if rank > g.rank || earlier_weak || (unique && g.rank == RANK_COMMON) {
                    let lost_unique = if g.unique == UniqueState::SELECTED {
                        // Only a section definition is ever selected as unique.
                        UniqueState::lost(g.def.section().unwrap().file.index())
                    } else {
                        g.unique
                    };
                    record_displaced(&mut positional_history, g, gidx);
                    g.def = Definition::Section(InputSymbolId::from_usize_unchecked(file_idx, sym_idx));
                    g.rank = rank;
                    g.unique = if unique {
                        UniqueState::SELECTED
                    } else if rank == RANK_WEAK {
                        lost_unique
                    } else {
                        UniqueState::NONE
                    };
                }
            }
        }
        debug_assert_eq!(initialized, region_len);
        // SAFETY: the walk initialized every global of the region.
        let globals: &mut [Global<'link>] = unsafe { std::slice::from_raw_parts_mut(region_ptr, initialized) };
        let undefined = (globals.iter().enumerate())
            .filter(|(_, global)| global.rank == RANK_UNDEF)
            .map(|(index, _)| GlobalId::from_u32(base + index as u32))
            .collect();
        tls_touched.sort_unstable();
        tls_touched.dedup();
        tls_touched.retain(|&index| globals[index as usize].rank != RANK_UNDEF);
        ShardOut {
            map,
            errors,
            saw_common,
            positional_history: positional_history
                .into_iter()
                .map(|history: UnrebasedPositionalHistory| history.rebase(base))
                .collect(),
            undefined,
            tls_candidates: tls_touched.into_iter().map(|index| GlobalId::from_u32(base + index)).collect(),
            marker: std::marker::PhantomData,
        }
    };
    let work: Vec<_> = numbered.into_iter().zip(regions).enumerate().collect();
    let shard_out: Vec<ShardOut<'link>> = if serial {
        work.into_iter().map(resolve_shard).collect()
    } else {
        work.into_par_iter().map(resolve_shard).collect()
    };
    // SAFETY: the shard regions partition [0, total) and each shard
    // initialized its whole region before its walk.
    unsafe { globals.set_len(total) };
    let file_globals = file_globals.into_iter().map(bytemuck::cast_slice_mut).collect();
    let keyed = keyed
        .zip(bald_resolve_name_keys::table(storage))
        .map(|(_, table)| bald_resolve_names::KeyedNames::new(table, word_bases.clone(), word_bits.clone()));
    ResolveMid { name_hash_keys, globals, shard_out, file_globals, errors: Vec::new(), keyed }
}

/// A second definition of an absolute symbol with the same value is not a
/// duplicate: GNU ld ignores it as harmless, and lld does so for a non-zero
/// value (its check reads a zero offset as "no offset"). Both keep the first.
/// Only a strong/strong collision reaches this.
#[cold]
#[inline(never)]
fn same_absolute(files: &[FileRef<'_>], previous: Definition, file: FileRef<'_>, symbol: usize, lld: bool) -> bool {
    let Definition::Section(previous) = previous else {
        return false;
    };
    let previous = &files[previous.file.index()].symbols[previous.sym.index()];
    let symbol = &file.symbols[symbol];
    previous.is_abs() && symbol.is_abs() && previous.st_value == symbol.st_value && !(lld && symbol.st_value == 0)
}

/// Only TLS definitions/references need this check. No extra table walk or
/// type lookup is charged to an ordinary definition's resolution.
#[cold]
#[inline(never)]
fn record_tls_definition(
    files: &[FileRef<'_>],
    file: usize,
    symbol: usize,
    global: &mut Global<'_>,
    index: u32,
    touched: &mut Vec<u32>,
) {
    // An earlier COMMON is TLS only if it was a TLS COMMON.
    let plain_common =
        matches!(global.def, Definition::Common { .. }) && global.tls & bald_resolve_types::TLS_COMMON == 0;
    if files[file].symbols[symbol].is_common() {
        if files[file].symbols[symbol].sym_type() == STT_TLS {
            global.tls |= TLS_REFERENCE | bald_resolve_types::TLS_COMMON;
            if plain_common {
                global.tls |= TLS_PLAIN_REFERENCE;
            }
        } else {
            global.tls |= TLS_PLAIN_REFERENCE;
        }
        touched.push(index);
        return;
    }
    let is_tls = |file: FileRef<'_>, index: usize| {
        let symbol = &file.symbols[index];
        symbol.sym_type() == STT_TLS
            || (symbol.sym_type() == STT_NOTYPE
                && file
                    .sym_real_section(index)
                    .is_some_and(|section| file.sections[section.index()].sh_flags & SHF_TLS != 0))
    };
    if is_tls(files[file], symbol) {
        global.tls |= TLS_REFERENCE;
        touched.push(index);
        let plain = match global.def {
            Definition::Section(previous) => !is_tls(files[previous.file.index()], previous.sym.index()),
            Definition::Common { .. } => plain_common,
            Definition::LinkerDefined
            | Definition::Absolute { .. }
            | Definition::WeakUndef
            | Definition::DeferredUndef
            | Definition::Dynamic { .. }
            | Definition::DiscardedCommon { .. } => false,
        };
        if plain {
            global.tls |= TLS_PLAIN_REFERENCE;
        }
    } else {
        global.tls |= TLS_PLAIN_REFERENCE;
    }
}

fn just_section(file: FileRef<'_>, symbol: usize) -> bool {
    symbol
        .checked_sub(file.first_global)
        .and_then(|global| file.gsym_meta_all().get(global))
        .is_some_and(|meta| meta.flags & bald_input_types::GsymMeta::JUST_SYMBOLS_SECTION != 0)
}
