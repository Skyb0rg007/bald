mod reachability;
use crate::{Options, binary::*, object::*};
use anyhow::{Context, Result, bail, ensure};
use bald_ragged_table::RaggedTable;
use crate::reachable::Reachable;
use hashbrown::{HashMap, HashSet};
use std::collections::{BTreeMap, BTreeSet};

pub(crate) type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
pub(crate) use crate::definitions::Definitions;

fn select_comdats<'a>(
    objects: &mut [Object<'a>],
    active: &[bool],
    selected: &mut HashSet<&'a str>,
) {
    for (i, o) in objects.iter_mut().enumerate().filter(|(i, _)| active[*i]) {
        let _ = i;
        if o.comdats.is_empty() {
            continue;
        }
        for c in o
            .code
            .iter_mut()
            .chain(o.data.iter_mut())
            .chain(o.defined_globals.iter_mut())
        {
            c.discarded = false;
        }
        o.discarded_tags.fill(false);
        for group in &o.comdats {
            let discard = !selected.insert(group.name);
            for &(kind, index) in &group.entries {
                match kind {
                    0 => o.data[index as usize].discarded = discard,
                    1 => o.code[index as usize - o.imports.len()].discarded = discard,
                    2 => o.defined_globals[index as usize - o.globals.len()].discarded = discard,
                    3 => o.discarded_tags[index as usize - o.tag_imports.len()] = discard,
                    _ => unreachable!(),
                }
            }
        }
    }
}

fn definitions<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    warnings: &mut Vec<String>,
    lto: &crate::lto::Lto,
    pool: Option<&rayon::ThreadPool>,
) -> Result<(
    Definitions<'a>,
    BTreeMap<String, crate::variants::Resolution>,
)> {
    if let Some(pool) = pool.filter(|pool| {
        pool.current_num_threads() > 1
            && !opts.relocatable
            && objects.iter().map(|o| o.symbols.len()).sum::<usize>() >= 16 * 1024
    }) && let Some(defs) = parallel_definitions(objects, active, opts, lto, pool)
    {
        return Ok((defs, BTreeMap::new()));
    }
    // Ordinary definitions can be selected while proving that their function
    // signatures agree. Avoid building another full name table just to find
    // that there are no variants. Exceptional inputs retain the variant pass
    // first, including its precedence over ordinary duplicate diagnostics.
    if let Some(defs) = select_definitions(objects, active, opts, warnings, lto, None)? {
        return Ok((defs, BTreeMap::new()));
    }
    let variants = crate::variants::analyze(objects, active, opts, warnings)?;
    let defs = select_definitions(objects, active, opts, warnings, lto, Some(&variants))?
        .expect("variant-aware definition selection is complete");
    Ok((defs, variants))
}

// Ordinary selection has no diagnostic side effects. Exceptional conflicts
// retry the existing ordered variant/diagnostic pass after all workers finish.
fn ordinary_winner(
    objects: &[Object<'_>],
    opts: &Options,
    bitcode: (&HashSet<String>, &[usize]),
    old: Ref,
    new: Ref,
) -> Option<Ref> {
    let prev = &objects[old.0].symbols[old.1];
    let symbol = &objects[new.0].symbols[new.1];
    if prev.kind != symbol.kind
        || (symbol.kind == 0 && !same_function_type(objects, old, new).unwrap_or(false))
    {
        return None;
    }
    if bitcode.0.contains(symbol.name) {
        let new_lto = bitcode.1.contains(&new.0);
        let old_lto = bitcode.1.contains(&old.0);
        if new_lto != old_lto {
            return Some(if new_lto { new } else { old });
        }
    }
    if !prev.weak()
        && !symbol.weak()
        && !prev.common()
        && !symbol.common()
        && !opts.allow_multiple_definition
    {
        return None;
    }
    let rank = |s: &Symbol| {
        if s.weak() {
            0
        } else if s.common() {
            1
        } else {
            2
        }
    };
    Some(if rank(symbol) > rank(prev) { new } else { old })
}

// Archive closure supplies the same definitions in input order as the final
// selection pass. Reuse its name IDs, but defer all exceptional diagnostics to
// the full pass so signature conflicts retain their established precedence.
fn record_definition<'a>(
    slots: &mut Vec<Option<(&'a str, Ref)>>,
    id: usize,
    objects: &[Object<'a>],
    opts: &Options,
    lto: &crate::lto::Lto,
    new: Ref,
) -> Option<()> {
    if slots.len() <= id {
        slots.resize(id + 1, None);
    }
    match &mut slots[id] {
        Some((_, old)) => {
            *old = ordinary_winner(
                objects,
                opts,
                (&lto.winning_bitcode, &lto.generated),
                *old,
                new,
            )?;
        }
        slot @ None => *slot = Some((objects[new.0].symbols[new.1].name, new)),
    }
    Some(())
}

fn parallel_definitions<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    lto: &crate::lto::Lto,
    pool: &rayon::ThreadPool,
) -> Option<Definitions<'a>> {
    use rayon::prelude::*;
    use std::hash::BuildHasher;
    let hasher = hashbrown::DefaultHashBuilder::default();
    let bitcode = (&lto.winning_bitcode, lto.generated.as_slice());
    let count = pool.current_num_threads().next_power_of_two().min(32) * 2;
    let jobs: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(oi, object)| {
            object
                .symbols
                .chunks(8192)
                .enumerate()
                .map(move |(chunk, symbols)| (oi, chunk * 8192, symbols))
        })
        .collect();
    // Amortize hash buckets across adjacent small objects. One bucket set
    // per object otherwise creates thousands of tiny allocations. Keep each
    // group's input order, so canonical keys and duplicate winners are stable.
    let mut groups = Vec::new();
    let mut begin = 0;
    let mut size = 0;
    for (index, (_, _, symbols)) in jobs.iter().enumerate() {
        size += symbols.len();
        if size >= 4096 {
            groups.push(&jobs[begin..=index]);
            begin = index + 1;
            size = 0;
        }
    }
    if begin != jobs.len() { groups.push(&jobs[begin..]); }
    pool.install(|| {
        let pending: Vec<Vec<Vec<(u64, Ref)>>> = groups
            .into_par_iter()
            .map(|group| {
                let size: usize = group.iter().map(|(_, _, symbols)| symbols.len()).sum();
                let mut buckets: Vec<_> = (0..count)
                    .map(|_| Vec::with_capacity(size.div_ceil(count) + 16))
                    .collect();
                for &(oi, start, symbols) in group {
                    for (offset, symbol) in symbols.iter().enumerate() {
                        if symbol.undefined()
                            || symbol.local()
                            || symbol.kind == 3
                            || objects[oi].discarded(symbol)
                        {
                            continue;
                        }
                        let hash = hasher.hash_one(symbol.name);
                        buckets[crate::definitions::bucket(hash, count)]
                            .push((hash, (oi, start + offset)));
                    }
                }
                buckets
            })
            .collect();
        let tables: Vec<_> = (0..count)
            .into_par_iter()
            .map(|bucket| {
                let capacity = pending.iter().map(|job| job[bucket].len()).sum();
                let mut table = HashMap::with_capacity_and_hasher(capacity, hasher.clone());
                for job in &pending {
                    for &(hash, r) in &job[bucket] {
                        let name = objects[r.0].symbols[r.1].name;
                        match table.raw_entry_mut().from_key_hashed_nocheck(hash, name) {
                            hashbrown::hash_map::RawEntryMut::Occupied(mut entry) => {
                                let winner =
                                    ordinary_winner(objects, opts, bitcode, *entry.get(), r)?;
                                entry.insert(winner);
                            }
                            hashbrown::hash_map::RawEntryMut::Vacant(entry) => {
                                entry.insert_hashed_nocheck(hash, name, r);
                            }
                        }
                    }
                }
                Some(table)
            })
            .collect();
        let tables = tables.into_iter().collect::<Option<Vec<_>>>()?;
        Some(Definitions::Sharded { hasher, tables })
    })
}

fn select_definitions<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    warnings: &mut Vec<String>,
    lto: &crate::lto::Lto,
    variants: Option<&BTreeMap<String, crate::variants::Resolution>>,
) -> Result<Option<Definitions<'a>>> {
    let mut defs = Definitions::new();
    // Large tables otherwise repeatedly rehash long names while growing.
    // Count eligible definitions, not all symbols (Rust has many locals and
    // declarations). Small inputs retain the single-pass allocation policy.
    if objects.iter().map(|o| o.symbols.len()).sum::<usize>() >= 16 * 1024 {
        let count = objects
            .iter()
            .enumerate()
            .filter(|(i, _)| active[*i])
            .map(|(_, o)| {
                o.symbols
                    .iter()
                    .filter(|s| !s.undefined() && !s.local() && s.kind != 3 && !o.discarded(s))
                    .count()
            })
            .sum();
        defs.reserve(count);
    }
    for (oi, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.undefined() && !s.local() && s.kind != 3 && !o.discarded(s))
        {
            let variant = variants
                .filter(|_| s.kind == 0)
                .and_then(|variants| variants.get(s.name));
            let mut entry = match defs.entry(s.name) {
                hashbrown::hash_map::Entry::Occupied(entry) => entry,
                hashbrown::hash_map::Entry::Vacant(entry) => {
                    entry.insert(variant.map_or((oi, si), |v| v.selected));
                    continue;
                }
            };
            let (pi, ps) = *entry.get();
            let prev = &objects[pi].symbols[ps];
            if variants.is_none() {
                let Some(winner) = ordinary_winner(
                    objects,
                    opts,
                    (&lto.winning_bitcode, &lto.generated),
                    (pi, ps),
                    (oi, si),
                ) else {
                    return Ok(None);
                };
                entry.insert(winner);
                continue;
            }
            ensure!(prev.kind == s.kind, "symbol kind mismatch for {}", s.name);
            if let Some(variant) = variant {
                entry.insert(variant.selected);
                continue;
            }
            if lto.winning_bitcode.contains(s.name) {
                let new_lto = lto.generated.contains(&oi);
                let old_lto = lto.generated.contains(&pi);
                if new_lto != old_lto {
                    if new_lto {
                        entry.insert((oi, si));
                    }
                    continue;
                }
            }
            let duplicate = !prev.weak() && !s.weak() && !prev.common() && !s.common();
            if duplicate && !opts.allow_multiple_definition {
                if variants.is_none() {
                    return Ok(None);
                }
                let message = format!(
                    "duplicate symbol {} in {} and {}",
                    s.name, objects[pi].name, o.name
                );
                ensure!(opts.no_inhibit_exec, "{message}");
                warnings.push(message);
            }
            let rank = |s: &Symbol| {
                if s.weak() {
                    0
                } else if s.common() {
                    1
                } else {
                    2
                }
            };
            if rank(s) > rank(prev)
                || (duplicate && opts.no_inhibit_exec && !opts.allow_multiple_definition)
            {
                entry.insert((oi, si));
            }
        }
    }
    Ok(Some(defs))
}

pub(crate) fn resolve(objects: &[Object], defs: &Definitions<'_>, r: Ref) -> Ref {
    let s = &objects[r.0].symbols[r.1];
    if s.local() {
        r
    } else {
        defs.get(s.name).copied().unwrap_or(r)
    }
}
fn add_export(exports: &mut BTreeMap<String, Ref>, name: String, target: Ref) -> Result<()> {
    if let Some(previous) = exports.insert(name.clone(), target) {
        ensure!(previous == target, "conflicting export name: {name}");
    }
    Ok(())
}

fn function_signature_is(
    objects: &[Object<'_>],
    r: Ref,
    params: &[wasmparser::ValType],
) -> Result<bool> {
    let ty = objects[r.0]
        .type_info
        .function(function_type_index(objects, r)?)?;
    Ok(ty.params() == params && ty.results().is_empty())
}
pub(crate) fn function_type_index(objects: &[Object<'_>], r: Ref) -> Result<u32> {
    let o = &objects[r.0];
    let s = &o.symbols[r.1];
    ensure!(s.kind == 0, "{} is not a function", s.name);
    let index = s.index as usize;
    let ty = if index < o.imports.len() {
        o.imports[index].ty
    } else {
        *o.functions
            .get(index - o.imports.len())
            .context("invalid function index")?
    };
    Ok(ty)
}
pub(crate) fn same_function_type(objects: &[Object<'_>], a: Ref, b: Ref) -> Result<bool> {
    Ok(objects[a.0].type_info.equivalent(
        function_type_index(objects, a)?,
        &objects[b.0].type_info,
        function_type_index(objects, b)?,
    ))
}

// An unresolved function's direct calls determine its import signature.
// Address-only declarations can use that signature too, without changing the
// independent call_indirect types at their use sites. Normalize the input import
// types so final and partial output share the existing import/resolution paths.
fn normalize_import_signatures(
    objects: &mut [Object<'_>],
    active: &[bool],
    defs: &Definitions<'_>,
) -> Result<()> {
    let mut groups = HashMap::<&str, Vec<Ref>>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in object.symbols.iter().enumerate() {
            if s.kind == 0 && s.undefined() && !s.local() && !defs.contains_key(s.name) {
                groups.entry(&s.name).or_default().push((oi, si));
            }
        }
    }
    let mut changes = Vec::new();
    for refs in groups.values() {
        if refs
            .iter()
            .all(|&r| same_function_type(objects, r, refs[0]).unwrap_or(false))
        {
            continue;
        }
        let selected = refs
            .iter()
            .copied()
            .find(|&(oi, si)| objects[oi].is_called_directly(si))
            .unwrap_or(refs[0]);
        for &r in refs {
            if !objects[r.0].is_called_directly(r.1) && !same_function_type(objects, r, selected)? {
                changes.push((r, selected));
            }
        }
    }
    drop(groups);
    for ((oi, si), selected) in changes {
        let source = &objects[selected.0];
        let import = &source.imports[source.symbols[selected.1].index as usize];
        let source_ty = import.ty;
        let existing = (0..objects[oi].type_info.len()).find(|&i| {
            objects[oi]
                .type_info
                .equivalent(i as u32, &source.type_info, source_ty)
        });
        let ty = if let Some(ty) = existing {
            ty
        } else {
            let base = objects[oi].type_info.len();
            let bytes = source.type_info.shifted_section(base as u32)?;
            let object = &mut objects[oi];
            object.type_info.read(&bytes)?;
            base + source_ty as usize
        };
        let object = &mut objects[oi];
        object.imports[object.symbols[si].index as usize].ty = ty as u32;
    }
    Ok(())
}
fn recover_signature_mismatches<'a>(
    objects: &mut [Object<'a>],
    active: &[bool],
    defs: &Definitions<'_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    storage: &'a bald_input_storage::LinkStorage,
    cache: Option<&crate::values::ResolutionCache>,
    aliases: Option<&[Ref]>,
) -> Result<HashSet<Ref>> {
    let mut mismatched_declarations = Vec::new();
    // Parallel prefill already identified every nonidentity resolution.
    // Use separate iteration paths so small/serial links keep their direct
    // object/symbol scan without a chained optional iterator on each symbol.
    let mut inspect = |i: usize, si: usize, o: &Object<'_>, s: &Symbol<'_>| -> Result<()> {
            let compute = || resolve(objects, defs, (i, si));
            let target = cache.map_or_else(compute, |cache| cache.resolve((i, si), compute));
            // A definition resolved to itself cannot have a different
            // signature. Input parsing already checked its type/index.
            if target == (i, si) {
                return Ok(());
            }
            let other = &objects[target.0].symbols[target.1];
            ensure!(s.kind == other.kind, "symbol kind mismatch for {}", s.name);
            if s.kind == 0 && !same_function_type(objects, (i, si), target)? {
                ensure!(
                    s.undefined() && !other.undefined(),
                    "function signature mismatch for {}",
                    s.name
                );
                if !o.is_called_directly(si) {
                    return Ok(());
                }
                diagnostics.warn(format_args!("function signature mismatch for {} (declared in {}, defined in {}); calls through this declaration will trap",
                    s.name, o.name, objects[target.0].name));
                mismatched_declarations.push((i, si));
            }
            Ok(())
    };
    match aliases {
        Some(aliases) => {
            for &(i, si) in aliases {
                let object = &objects[i];
                let symbol = &object.symbols[si];
                if !symbol.local() { inspect(i, si, object, symbol)?; }
            }
        }
        None => {
            for (i, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                for (si, symbol) in object.symbols.iter().enumerate().filter(|(_, symbol)| !symbol.local()) {
                    inspect(i, si, object, symbol)?;
                }
            }
        }
    }
    // Keep each declaration's type and symbol index, replacing its resolution
    // with a local function. Existing GC, tables, GOT, compression and relocation
    // handling then treat the stub like any other defined function.
    let signature_stubs: HashSet<_> = mismatched_declarations.iter().copied().collect();
    for r in mismatched_declarations {
        make_signature_stub(objects, r, storage)?;
        if let Some(cache) = cache {
            cache.set(r, r);
        }
    }
    Ok(signature_stubs)
}

fn make_signature_stub<'a>(
    objects: &mut [Object<'a>],
    (oi, si): Ref,
    storage: &'a bald_input_storage::LinkStorage,
) -> Result<()> {
    let object = &mut objects[oi];
    object.initializer_symbols.take();
    let symbol = &mut object.symbols[si];
    let ty = if (symbol.index as usize) < object.imports.len() {
        object.imports[symbol.index as usize].ty
    } else {
        object.functions[symbol.index as usize - object.imports.len()]
    };
    symbol.index = (object.imports.len() + object.code.len()).try_into()?;
    symbol.flags = (symbol.flags & !(0x10 | 0x20 | 3)) | 2 | 4;
    symbol.name = storage.retain(format!("signature_mismatch:{}", symbol.name));
    object.functions.push(ty);
    object.code.push(Chunk {
        bytes: TRAP_BODY,
        start: 0,
        alignment_and_flags: 0,
        retain: false,
        relocs: 0..0,
        discarded: false,
        tls: false,
    });
    Ok(())
}

fn align(n: u64, power: u32) -> Result<u64> {
    let alignment = 1u64.checked_shl(power).context("alignment overflow")?;
    let aligned =
        bald_arithmetic::checked_align_up_pow2(n, alignment).context("linear memory overflow")?;
    Ok(aligned)
}

pub struct Linked {
    pub bytes: Vec<u8>,
    pub validation: Option<(usize, Result<()>)>,
    pub staged: Option<crate::output::Staged>,
    pub prepared: Option<Result<crate::output::Prepared>>,
}

enum ArchivePool {
    Scoped(rayon::ThreadPool),
    Process(bald_process_lifetime::ProcessLifetime<rayon::ThreadPool>),
}

// WebAssembly's metadata and per-function phases repay eight workers before
// the native linker's eight-MiB transition. Keep placement from the shared
// builder and limit this refinement to automatic medium-size batches with
// at most 128 inputs, whose original budget is at most eight workers.
impl ArchivePool {
    fn new(opts: &Options, environment: bald_env::WorkerConfig, bytes: usize) -> Result<Self> {
        Self::with_storage(opts, environment, bytes, None, 0)
    }

    fn with_storage(
        opts: &Options,
        environment: bald_env::WorkerConfig,
        bytes: usize,
        storage: Option<&bald_input_storage::LinkStorage>,
        direct_files: usize,
    ) -> Result<Self> {
        let builder = bald_pool::sized_builder(
            environment, opts.threads, opts.inputs.len(), Some(bytes as u64), false, false,
        );
        let automatic = bald_pool::allows_automatic_route(environment, opts.threads);
        let builder = if automatic && opts.inputs.len() <= 128
            && (4 * 1024 * 1024..8 * 1024 * 1024).contains(&bytes) {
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
                Some(bytes as u64), workers,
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
            (bald_pool::threads(environment, opts.threads) >= 8).then(|| {
                bald_input_storage::CompactArenaSeed::reserve(storage.clone(), capacity)
            }).flatten()
        });
        let process = opts.lto_worker.process_lifetime && rayon::current_thread_index().is_none();
        let pool = bald_pool::build_seeded(builder, seed, process, bald_pool::StartupWait::Park)?;
        if process {
            Ok(Self::Process(bald_process_lifetime::ProcessLifetime::new(pool)))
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

const PARSE_MIN_BYTES: usize = 256 * 1024;

#[cfg(test)]
mod archive_pool_tests {
    #[test]
    fn serial_archive_expansion_keeps_parallel_identities_and_first_error() {
        let storage = bald_input_storage::LinkStorage::default();
        let context = bald_input_load::InputContext::new(
            &storage, bald_input_cache_state::CacheHandles::new(None).recorder(),
            false, false, None,
        );
        let pool = rayon::ThreadPoolBuilder::new().num_threads(8).build().unwrap();
        let mut bytes = bald_input_archive::ARCHIVE_MAGIC.to_vec();
        let mut offsets = Vec::new();
        for index in 0..80u8 {
            offsets.push(bytes.len());
            let header = format!("{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}`\n",
                                 "same.o/", 0, 0, 0, "100644", 3);
            assert_eq!(header.len(), 60);
            bytes.extend_from_slice(header.as_bytes());
            bytes.extend_from_slice(&[index, 0, 1, b'\n']);
        }
        let parallel = pool.install(|| {
            bald_input_archive::parse_archive_with_unique_names(&context, "members.a", &bytes, false)
        }).unwrap();
        let serial = bald_input_archive::parse_archive_with_unique_names_serial(
            &context, "members.a", &bytes, false,
        ).unwrap();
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
        let parallel = pool.install(|| {
            bald_input_archive::parse_archive_with_unique_names(&context, "members.a", &damaged, false)
        }).err().unwrap().to_string();
        let serial = bald_input_archive::parse_archive_with_unique_names_serial(
            &context, "members.a", &damaged, false,
        ).err().unwrap().to_string();
        assert_eq!(serial, parallel);
        assert!(serial.contains(&format!("offset {}", offsets[1])));
    }
}

/// Consecutive eager native inputs can be parsed independently. Drain at input
/// kind boundaries so archives, stubs, LTO and diagnostics retain their order.
#[derive(Default)]
struct EagerInputs<'a>(Vec<(String, &'a [u8])>);

impl<'a> EagerInputs<'a> {
    fn substantial(&self) -> bool {
        self.0.len() > 1 && self.0.iter().map(|(_, bytes)| bytes.len()).sum::<usize>() >= PARSE_MIN_BYTES
    }

    fn parse(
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
                opts, environment, bytes, None,
                if self.0.len() == opts.inputs.len() { self.0.len() } else { 0 },
            )?);
        }
        self.parse_in_pool(opts, pool.as_deref().filter(|_| parallel))
    }

    fn parse_in_pool(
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
                    .into_iter().zip(slots.iter_mut()).collect();
                jobs.sort_unstable_by_key(|((_, bytes), _)| std::cmp::Reverse(bytes.len()));
                pool.install(|| {
                    jobs.into_par_iter().with_max_len(1).for_each(|((name, bytes), slot)| {
                        *slot = Some(Object::parse_for_link(opts, name.clone(), bytes).with_context(|| name));
                    });
                });
                slots.into_iter().map(|slot| slot.expect("completed parse task")).collect()
            } else {
                pool.install(|| {
                    std::mem::take(&mut self.0)
                        .into_par_iter()
                        .map(|(name, bytes)| Object::parse_for_link(opts, name.clone(), bytes).with_context(|| name))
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
struct LazyInputs<'a>(Vec<(&'a str, &'a [u8])>);

impl<'a> LazyInputs<'a> {
    fn parse(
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
fn parse_native_inputs<'a>(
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
        let bytes = pending_lazy.0.iter().map(|(_, bytes)| bytes.len()).sum::<usize>();
        if bytes >= PARSE_MIN_BYTES && bald_pool::threads(environment, opts.threads) > 1 {
            *pool = Some(ArchivePool::new(opts, environment, bytes)?);
        }
    }
    if let Some(workers) = pool.as_deref().filter(|workers| {
        workers.current_num_threads() > 1 && eager.substantial() && !pending_lazy.0.is_empty()
    }) {
        let (eager_result, lazy_result) = workers.install(|| rayon::join(
            || eager.parse_in_pool(opts, Some(workers)),
            || pending_lazy.parse(lazy, Some(workers)),
        ));
        objects.extend(eager_result?);
        lazy_result?;
    } else {
        objects.extend(eager.parse(opts, environment, pool)?);
        pending_lazy.parse(lazy, pool.as_deref())?;
    }
    Ok(())
}

impl Linked {
    fn new(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            validation: None,
            staged: None,
            prepared: None,
        }
    }
}

pub fn link(opts: &Options, diagnostics: &bald_args_diagnostics::Diagnostics) -> Result<Linked> {
    let storage = bald_input_storage::LinkStorage::new();
    // Reuse the workers' compact first block on the calling thread too. Tiny
    // input probes need only ordinary pages; larger links retain arena refill.
    if let Some(seed) = bald_input_storage::CompactArenaSeed::reserve(storage.clone(), 1) {
        seed.install_worker(0);
    }
    let context = bald_input_load::InputContext::new(
        &storage,
        bald_input_cache_state::CacheRecorder::disabled(),
        opts.reproduce.is_some(),
        opts.verbose,
        None,
    );
    let mut timer = bald_timing::Timer::new(
        opts.time,
        false,
        opts.time_trace.is_some(),
        std::time::Instant::now(),
        None,
        None,
    );
    let result = link_impl(opts, diagnostics, &storage, &context, &mut timer);
    timer.phase("wasm-finish");
    if let Some(path) = &opts.time_trace {
        let default_path = opts.output.with_extension("time-trace.json");
        let path = if path.as_os_str().is_empty() {
            &default_path
        } else {
            path
        };
        let transaction = bald_output_io::OutputTransaction::default();
        bald_timing::write_time_trace(path, 0, timer.samples(), &transaction)?;
        transaction.commit();
    }
    if let Some(path) = &opts.reproduce {
        let transaction = bald_output_io::OutputTransaction::default();
        let mut argv: Vec<_> = opts.command_line.iter().map(String::as_str).collect();
        // The replay output belongs to the extracted directory.
        argv.extend(["-o", "reproduced.wasm"]);
        bald_reproduce::write(
            path,
            &opts.output,
            &opts.aux_files,
            context.dependencies(),
            &argv,
            env!("CARGO_PKG_VERSION"),
            &transaction,
            |path, error| {
                diagnostics.warn(format_args!("cannot reproduce {}: {error}", path.display()))
            },
        )?;
        transaction.commit();
    }
    result
}

fn link_impl<'a>(
    opts: &Options,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    storage: &'a bald_input_storage::LinkStorage,
    context: &bald_input_load::InputContext<'a>,
    timer: &mut bald_timing::Timer,
) -> Result<Linked> {
    let mut objects = Vec::new();
    let mut eager = EagerInputs::default();
    let mut lazy = Vec::new();
    let mut pending_lazy = LazyInputs::default();
    let mut extraction_rows = Vec::new();
    let mut lto = crate::lto::Lto::new();
    let mut libraries = Vec::<crate::dso::Library>::new();
    let mut library_paths = Vec::new();
    // Lookup-only maps: input/library order decides winners, not iteration.
    let mut shared_definitions = HashMap::new();
    let mut stubs = HashMap::<String, Vec<String>>::new();
    let environment = bald_env::workers();
    ensure!(!environment.invalid(), "invalid RAYON_NUM_THREADS");
    let mut archive_pool = None;
    let mut archive_work = 0usize;
    let mut input_names = Vec::new();
    for (input_index, (path, whole)) in opts.inputs.iter().enumerate() {
        input_names.push(path.to_string_lossy());
        let bytes = bald_input_load::mmap_input(context, path).or_else(|error| {
            parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            Err(error)
        })?;
        if bytes.starts_with(b"#STUB") {
            parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            for line in std::str::from_utf8(bytes)?
                .lines()
                .skip(1)
                .filter(|line| !line.trim().is_empty() && !line.starts_with('#'))
            {
                let (symbol, deps) = line.split_once(':').context("invalid stub library line")?;
                stubs.insert(
                    symbol.trim().to_owned(),
                    deps.split(',')
                        .map(str::trim)
                        .filter(|s| !s.is_empty())
                        .map(str::to_owned)
                        .collect(),
                );
            }
            continue;
        }
        let library = crate::dso::Library::parse(path, bytes);
        if !matches!(&library, Ok(None)) {
            parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
        }
        if let Some(library) = library? {
            ensure!(
                opts.pic(),
                "shared-library inputs currently require --shared or --pie"
            );
            let canonical = path.canonicalize()?;
            if let Some(index) = libraries.iter().position(|old| old.name == library.name) {
                ensure!(
                    library_paths[index] == canonical,
                    "conflicting shared-library dependency name: {}",
                    library.name
                );
                continue;
            }
            library_paths.push(canonical);
            for name in library.exports.keys() {
                shared_definitions
                    .entry(name.clone())
                    .or_insert(libraries.len());
            }
            libraries.push(library);
            continue;
        }
        let thin = bytes.starts_with(bald_input_archive::THIN_MAGIC);
        if thin || bytes.starts_with(bald_input_archive::ARCHIVE_MAGIC) {
            // Tiny eager batches cannot repay another parallel join. Finish
            // them before constructing the archive pool, as in the serial path.
            if *whole || (!eager.0.is_empty() && !eager.substantial()) {
                parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            }
            // The shared parser owns GNU/BSD names, thin-member loading and
            // archive fan-out policy. Keep its work in bald's bounded local
            // pool rather than implicitly starting Rayon's global executor.
            // A small inline archive cannot repay pool startup by itself.
            // Count preceding archives as well so interleaved small archives
            // still activate the requested pool once their combined work grows.
            // Thin headers alone do not prove substantial work. Defer pool
            // startup until the mapped members reveal their actual bytes.
            if archive_pool.is_none() {
                archive_work = archive_work.saturating_add(bytes.len());
            }
            if archive_pool.is_none()
                && (archive_work >= PARSE_MIN_BYTES || eager.substantial())
            {
                let eager_bytes: usize = eager.0.iter().map(|(_, bytes)| bytes.len()).sum();
                let pool_bytes = if eager.0.len() > 1 && eager_bytes >= PARSE_MIN_BYTES {
                    eager_bytes
                } else {
                    archive_work
                };
                archive_pool = Some(ArchivePool::with_storage(opts, environment, pool_bytes, Some(storage), 0).or_else(|error| {
                    parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
                    Err(error)
                })?);
            }
            let archive_name = storage.retain(path.display().to_string());
            let members = if let Some(pool) = archive_pool.as_ref() {
                pool.install(|| {
                    bald_input_archive::parse_archive_with_unique_names(
                        context, archive_name, bytes, thin,
                    )
                })
            } else {
                bald_input_archive::parse_archive_with_unique_names_serial(
                    context, archive_name, bytes, thin,
                )
            };
            let mut members = members.or_else(|error| {
                parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
                Err(error)
            })?;
            input_names.extend(members.iter().map(|m| std::borrow::Cow::Borrowed(m.name)));
            members.retain(|m| !m.name.ends_with(".rmeta)") && !m.name.ends_with(".rmeta"));
            if !whole && members.iter().all(|m| !bald_llvm_lto::is_bitcode(m.data)) {
                // Consecutive native archives share one metadata scan. Rust
                // archives often have just one object, so per-archive joins
                // leave the remaining workers idle. Selection stays ordered.
                pending_lazy.0.extend(
                    members.into_iter().map(|member| (member.name, member.data)),
                );
                continue;
            }
            parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            for member in members {
                if bald_llvm_lto::is_bitcode(member.data) {
                    objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
                    if *whole {
                        lto.add(member.name, member.data, opts)?;
                    } else {
                        let metadata = lto.metadata(member.data, opts)?;
                        lazy.push(crate::archive::Lazy::bitcode(
                            member.name,
                            member.data,
                            metadata,
                        )?);
                    }
                } else if *whole {
                    eager.0.push((member.name.to_owned(), member.data));
                    if opts.trace || opts.verbose {
                        objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
                    }
                } else {
                    lazy.push(
                        crate::archive::Lazy::new(member.name, member.data)
                            .with_context(|| member.name.to_owned())?,
                    );
                }
            }
        } else if opts.lazy_inputs.contains(&input_index) && !whole {
            if !eager.0.is_empty() && !eager.substantial() {
                parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            }
            let name = storage.retain(path.display().to_string());
            if bald_llvm_lto::is_bitcode(bytes) {
                parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
                let metadata = lto.metadata(bytes, opts)?;
                lazy.push(crate::archive::Lazy::bitcode(name, bytes, metadata)?);
            } else {
                pending_lazy.0.push((name, bytes));
            }
        } else if bald_llvm_lto::is_bitcode(bytes) {
            parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            lto.add(&path.display().to_string(), bytes, opts)?;
        } else {
            if !pending_lazy.0.is_empty() {
                parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
            }
            eager.0.push((path.display().to_string(), bytes));
            if opts.trace || opts.verbose {
                objects.extend(eager.parse(opts, environment, &mut archive_pool)?);
            }
        }
    }
    parse_native_inputs(&mut eager, &mut pending_lazy, &mut objects, &mut lazy, opts, environment, &mut archive_pool)?;
    // One large object has no input-level parsing parallelism, but its code
    // still benefits from the shared emission and validation worker budget.
    // Price actual code bytes so a large data-only input stays on its cheap path.
    if archive_pool.is_none() && bald_pool::threads(environment, opts.threads) > 1 {
        let code_bytes: usize = objects
            .iter()
            .flat_map(|object| &object.code)
            .map(|code| code.bytes.len())
            .sum();
        if code_bytes as u64 >= crate::validate::WIDE_MIN_BYTES {
            archive_pool = Some(ArchivePool::new(opts, environment, code_bytes)?);
        }
    }
    let mut active = vec![true; objects.len()];
    let mut names = crate::names::Names::default();
    // Native provider metadata already supplies a checked upper bound. Avoid
    // growing and copying both interner arrays repeatedly on large archives.
    let provider_names: usize = lazy.iter().map(|member| member.definitions.len()).sum();
    let parallel_names = archive_pool.as_deref().filter(|pool| {
        pool.current_num_threads() > 1
            && provider_names >= 4 * 1024
            // Medium tables repay parallel hashing only when spellings carry
            // enough bytes. Many short archive names keep the serial path.
            && (provider_names >= 32 * 1024
                || lazy.iter().flat_map(|member| &member.definitions)
                    .map(|name| name.len()).sum::<usize>() >= PARSE_MIN_BYTES)
            && lazy.iter().all(|member| member.bitcode_metadata.is_none())
    });
    let mut member_lengths = Vec::with_capacity(lazy.len());
    let member_ids = if let Some(pool) = parallel_names {
        let inputs = lazy.iter().flat_map(|member| member.definitions.iter().copied());
        let (built, ids) = crate::names::Names::parallel_inputs(inputs, provider_names, pool);
        names = built;
        member_lengths.extend(lazy.iter().map(|member| member.definitions.len()));
        ids
    } else {
        if provider_names >= 4 * 1024 {
            names.reserve(provider_names);
        }
        let mut ids = Vec::with_capacity(provider_names);
        for member in &lazy {
            let start = ids.len();
            if member.bitcode_metadata.is_none() {
                ids.extend(member.definitions.iter().map(|&name| names.intern_input(name)));
            } else {
                ids.extend(member.definitions().map(|name| names.intern(name)));
            }
            member_lengths.push(ids.len() - start);
        }
        ids
    };
    // The interner already returned IDs in member/input order. Keep that
    // allocation and lend each member its slice instead of copying every ID
    // into a separate allocation before constructing the extraction index.
    let mut remaining = member_ids.as_slice();
    let member_definitions: Vec<_> = member_lengths.into_iter().map(|len| {
        let (member, rest) = remaining.split_at(len);
        remaining = rest;
        member
    }).collect();
    debug_assert!(remaining.is_empty());
    // Native interning proves global uniqueness when every provider received
    // a distinct ID. Reuse that fact instead of recounting every definition.
    let mut extraction = if provider_names == names.symbol_count()
        && lazy.iter().all(|member| member.bitcode_metadata.is_none())
    {
        bald_archive_extract::IdMemberOrder::new_unique(names.symbol_count(), &member_definitions)?
    } else {
        bald_archive_extract::IdMemberOrder::new(names.symbol_count(), &member_definitions)?
    };
    // Original input order is immutable across generated-object replacement.
    // Native/COMDAT winners are not: those must still be rebuilt on retirement.
    let input_order: hashbrown::HashMap<String, usize> =
        if lto.dirty || lazy.iter().any(|m| bald_llvm_lto::is_bitcode(m.bytes)) {
            let mut order = hashbrown::HashMap::new();
            for (index, name) in input_names.iter().enumerate() {
                order.entry(name.to_string()).or_insert(index);
            }
            order
        } else {
            hashbrown::HashMap::new()
        };
    timer.phase("wasm-inputs");
    let mut roots = opts.exports.clone();
    if let Some(entry) = &opts.entry {
        roots.push(entry.clone());
    }
    // Conditional exports select lazy definitions just like -u, but absent
    // symbols must not become required exports (or activate unrelated stubs).
    let optional_roots: Vec<_> = opts
        .export_if_defined
        .iter()
        .map(|name| names.intern(name))
        .filter(|id| extraction.first_unselected_provider(id).is_some())
        .collect();
    // Appending an archive member cannot displace an earlier COMDAT. Track
    // symbol presence for extraction incrementally; full resolution (including
    // duplicate and signature diagnostics) still runs at closure and before LTO.
    let mut processed = 0;
    let mut comdats = HashSet::new();
    let mut native = bald_archive_extract::IdState::new(0)?;
    let mut preinterned_object = None;
    let mut preinterned_member = None;
    let mut retained_definitions = (!opts.relocatable
        && opts.wrap.is_empty()
        && lto.input_count() == 0
        && lazy.iter().all(|member| member.bitcode_metadata.is_none()))
        .then(|| Vec::with_capacity(names.symbol_count()));
    let mut referenced = Vec::new();
    // Before code generation, unwrapped definitions only accumulate until closure.
    // Preserve the unresolved frontier instead of rebuilding it from every
    // historical reference after each single-member archive extraction. LTO
    // retirement and wrapping keep their full recomputation policy.
    let mut incremental_needed = opts.wrap.is_empty();
    let mut needed = HashSet::new();
    let mut referenced_cursor = 0;
    let mut roots_cursor = 0;
    let mut runtime_needed = HashSet::new();
    let mut runtime_preselected = false;
    let mut runtime_candidates = Vec::new();
    let mut runtime_hint_cursor = 0;
    if incremental_needed {
        needed.extend(opts.undefined.iter().map(|n| names.intern(n)));
        needed.extend(optional_roots.iter().copied());
    }
    // Native, unwrapped extraction only accumulates references/definitions.
    // Parse a bounded batch from its current frontier on the existing pool,
    // but keep selection, diagnostics and reports in their serial order.
    let parse_pool = archive_pool.as_ref().filter(|pool| {
        pool.current_num_threads() > 1
            && opts.wrap.is_empty()
            && lto.input_count() == 0
            && lazy.iter().all(|m| !bald_llvm_lto::is_bitcode(m.bytes))
            // If even a batch of the largest member cannot meet the byte
            // threshold, do not repeatedly collect and sort a tiny frontier.
            && lazy
                .iter()
                .map(|m| m.bytes.len())
                .max()
                .unwrap_or(0)
                .saturating_mul(pool.current_num_threads().saturating_mul(2))
                >= PARSE_MIN_BYTES
    });
    let mut parsed_members = crate::archive::pending::Pending::new(
        parse_pool.map_or(0, |pool| pool.current_num_threads().saturating_mul(2)),
    );
    let mut frontier_seen = Vec::new();

    let resolved = crate::archive::pending::scoped(parse_pool.map(|pool| &**pool), |scope| {
        // Keep resolution on the caller while scoped jobs fill ordered slots.
        // Scope completion joins unused speculative work on every return path.
        let resolved = loop {
            select_comdats(
                &mut objects[processed..],
                &active[processed..],
                &mut comdats,
            );
            // Eager-only native links have no extraction fixpoint to compute.
            // Resolve their definitions directly instead of interning every symbol
            // into a second table used solely to discover additional inputs. Stub
            // dependencies and LTO still need the normal closure below.
            if lazy.is_empty() && !lto.dirty && stubs.is_empty() {
                let mut duplicate_warnings = Vec::new();
                let (defs, variants) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut duplicate_warnings,
                    &lto,
                    archive_pool.as_deref(),
                )?;
                break (defs, variants, duplicate_warnings);
            }
            for (i, o) in objects
                .iter()
                .enumerate()
                .skip(processed)
                .filter(|(i, _)| active[*i])
            {
                let preinterned = preinterned_object == Some(i);
                let mut provider_ids = preinterned_member
                    .filter(|_| preinterned)
                    .map(|index: usize| member_definitions[index].iter().copied());
                for (si, s) in o.symbols.iter().enumerate() {
                    if s.undefined() && !s.weak() {
                        let id = names.intern(&s.name);
                        if native.reference(id)? {
                            referenced.push(id);
                        }
                    } else if !s.undefined()
                        && !s.local()
                        && s.kind != 3
                        && !o.discarded(s)
                    {
                        let id = if preinterned {
                            if retained_definitions.is_none() {
                                continue;
                            }
                            provider_ids
                                .as_mut()
                                .unwrap()
                                .next()
                                .expect("validated provider definition")
                        } else {
                            let id = names.intern_input(s.name);
                            native.add_definitions([id])?;
                            id
                        };
                        if let Some(slots) = &mut retained_definitions
                            && record_definition(slots, id, &objects, opts, &lto, (i, si)).is_none()
                        {
                            retained_definitions = None;
                        }
                    }
                }
            }
            processed = objects.len();
            preinterned_object = None;
            preinterned_member = None;
            if incremental_needed {
                needed.extend(referenced[referenced_cursor..].iter().copied());
                referenced_cursor = referenced.len();
                needed.extend(roots[roots_cursor..].iter().map(|n| names.intern(n)));
                roots_cursor = roots.len();
            } else {
                needed.clear();
                needed.extend(referenced.iter().copied());
                needed.extend(roots.iter().chain(&opts.undefined).map(|n| names.intern(n)));
                needed.extend(optional_roots.iter().copied());
            }
            needed.extend(runtime_needed.iter().copied());
            lto.extend_needed(&mut names, &mut needed, !incremental_needed)?;
            if !incremental_needed {
                crate::wrap::needed(opts, &objects, &active, &lto, &mut names, &mut needed);
            }
            if shared_definitions.is_empty() {
                needed.retain(|n| !native.is_defined(*n));
            } else {
                needed.retain(|n| !native.is_defined(*n) && !shared_definitions.contains_key(names.get(*n)));
            }
            // Empty stub tables cannot activate dependencies. Do not rescan the
            // unresolved frontier merely to repeat unsuccessful spelling lookups.
            while !stubs.is_empty() {
                let mut dependencies = Vec::new();
                for name in &needed {
                    if let Some(pending) = stubs.get_mut(names.get(*name)) {
                        // Dependencies become permanent roots below, including
                        // across LTO retirement. Activate each list only once;
                        // retain its key to keep allowing the corresponding import.
                        dependencies.append(pending);
                    }
                }
                let mut changed = false;
                for name in dependencies {
                    if !roots.contains(&name) {
                        roots.push(name.clone());
                    }
                    let id = names.intern(&name);
                    if !native.is_defined(id) {
                        changed |= needed.insert(id);
                    }
                }
                if !changed {
                    break;
                }
            }
            // A speculative member can stop being needed after an earlier member
            // supplies its symbols. Refill for the next selected member instead of
            // letting that unused cached result disable all later parallel parses.
            let selected_member = extraction.select(&needed);
            if let Some(pool) = parse_pool.filter(|pool| {
                parsed_members.available() > 1
                    && selected_member.is_some_and(|index| {
                        !parsed_members.contains_key(&index)
                            || parsed_members.len() <= pool.current_num_threads()
                    })
            }) {
                // Several unresolved names can point to the same member. Reject
                // duplicate IDs before the parsed-result lookup and ordering work.
                frontier_seen.resize(lazy.len(), false);
                frontier_seen.fill(false);
                let mut frontier = Vec::with_capacity((needed.len() + 1).min(lazy.len()));
                for index in needed
                    .iter()
                    .filter_map(|id| extraction.first_unselected_provider(id))
                    .chain(selected_member)
                {
                    if !std::mem::replace(&mut frontier_seen[index], true)
                        && !parsed_members.contains_key(&index)
                    {
                        frontier.push(index);
                    }
                }
                let limit = parsed_members.available().min(pool.current_num_threads().saturating_mul(2));
                if frontier.len() > limit {
                    frontier.select_nth_unstable(limit);
                    frontier.truncate(limit);
                }
                // Preserve the same earliest member batch and its input ordering.
                frontier.sort_unstable();
                let bytes: usize = frontier.iter().map(|&i| lazy[i].bytes.len()).sum();
                if frontier.len() > 1 && bytes >= PARSE_MIN_BYTES {
                    // Run larger members first within this bounded frontier.
                    // Only serial selection consumes a result or its error.
                    frontier.sort_unstable_by_key(|&index| std::cmp::Reverse(lazy[index].bytes.len()));
                    let scope = scope.expect("parallel archive scope");
                    for i in frontier {
                        let name = lazy[i].name;
                        let bytes = lazy[i].bytes;
                        let inserted = parsed_members.insert(scope, i, move || {
                            Object::parse_for_link(opts, name.to_owned(), bytes)
                        });
                        debug_assert!(inserted, "bounded unique parse job");
                    }
                }
            }
            if let Some(index) = selected_member {
                let member = &mut lazy[index];
                if opts.why_extract.is_some() {
                    let symbol = member
                        .definitions()
                        .find(|n| needed.contains(&names.intern(n)))
                        .unwrap()
                        .to_owned();
                    let reference = objects
                        .iter()
                        .enumerate()
                        .filter(|(i, _)| active[*i])
                        .find(|(_, o)| o.symbols.iter().any(|s| s.undefined() && s.name == symbol))
                        .map(|(_, o)| o.name.clone())
                        .unwrap_or_else(|| "<internal>".into());
                    extraction_rows.push((reference, member.name.to_owned(), symbol));
                }
                if bald_llvm_lto::is_bitcode(member.bytes) {
                    lto.add_metadata(
                        member.name,
                        member.bytes,
                        member
                            .bitcode_metadata
                            .take()
                            .expect("unselected bitcode metadata"),
                        opts,
                    )?;
                } else {
                    // A selected member can introduce an earlier dependency than
                    // another cached member. Consume errors only when selected.
                    let object = parsed_members
                        .remove(&index)
                        .unwrap_or_else(|| Object::parse_for_link(opts, member.name.to_owned(), member.bytes))
                        .with_context(|| member.name.to_owned())?;
                    crate::reports::parsed(opts, &object);
                    if object.comdats.is_empty() && opts.wrap.is_empty() {
                        // The provider scan already interned these exact native
                        // definitions. Full parsing has now validated the member;
                        // no COMDAT can discard or change its definition set.
                        native.add_definitions(member_definitions[index].iter().copied())?;
                        preinterned_object = Some(objects.len());
                        preinterned_member = Some(index);
                    }
                    objects.push(object);
                    active.push(true);
                    if !lto.generated.is_empty()
                        && objects
                            .last()
                            .unwrap()
                            .symbols
                            .iter()
                            // A new native reference/definition can change the
                            // visibility or winner of an IR definition. Merely
                            // satisfying an IR declaration does not invalidate
                            // the generated code.
                            .any(|s| !s.local() && lto.has_definition(&s.name))
                    {
                        lto.dirty = true;
                    }
                }
            } else if lto.dirty {
                if !runtime_preselected {
                    runtime_preselected = true;
                    // Codegen can introduce runtime calls absent from IR's symbol
                    // table. Select their bitcode providers before compiling, or a
                    // single libcall can make us optimize the entire program twice.
                    // Native providers stay lazy; never jump over an earlier native
                    // archive member to select a later bitcode definition.
                    for name in lto.runtime_libcalls(None)? {
                        let id = names.intern(&name);
                        if !native.is_defined(id)
                            && !shared_definitions.contains_key(&name)
                            && extraction
                                .first_unselected_provider(&id)
                                .is_some_and(|i| bald_llvm_lto::is_bitcode(lazy[i].bytes))
                        {
                            runtime_needed.insert(id);
                        }
                    }
                    let providers: HashSet<_> = runtime_needed
                        .iter()
                        .filter_map(|id| extraction.first_unselected_provider(id))
                        .collect();
                    let bytes: usize = providers.iter().map(|&i| lazy[i].bytes.len()).sum();
                    let preselect = crate::lto::preselect_runtime(lto.input_bytes(), bytes);
                    if opts.verbose {
                        eprintln!(
                            "bald-wasm: {} runtime bitcode candidates, {bytes} bytes, {} selected IR bytes; preselect={preselect}",
                            providers.len(),
                            lto.input_bytes()
                        );
                    }
                    if preselect {
                        // Freeze the original budget and providers. New hints may
                        // activate these members, never alternate native providers
                        // or a larger speculative closure admitted after filtering.
                        runtime_candidates.extend(runtime_needed.iter().filter_map(|&id| {
                            extraction
                                .first_unselected_provider(&id)
                                .map(|member| (id, member))
                        }));
                    }
                }
                runtime_needed.clear();
                if !runtime_candidates.is_empty() && runtime_hint_cursor < lto.input_count() {
                    // A newly selected helper can itself lower to another helper
                    // (e.g. atan2 IR contains llvm.atan). Reuse the input frontier:
                    // inspect each module's intrinsic hints only once before LTO.
                    let hints: HashSet<_> = lto
                        .runtime_libcalls(Some(runtime_hint_cursor))?
                        .iter()
                        .map(|name| names.intern(name))
                        .collect();
                    runtime_hint_cursor = lto.input_count();
                    runtime_candidates.retain(|&(id, member)| {
                        !extraction.is_selected(member)
                            && !native.is_defined(id)
                            && !lto.has_extraction_definition(id)
                    });
                    runtime_needed.extend(
                        runtime_candidates
                            .iter()
                            .filter_map(|&(id, _)| hints.contains(&id).then_some(id)),
                    );
                    if !runtime_needed.is_empty() {
                        continue;
                    }
                }
                runtime_candidates.clear();
                // These were extraction hints, not user roots. Once closure is
                // reached, let LLVM discard unused helpers and do not use stale
                // hints to pull alternate providers after generated-object changes.
                runtime_needed.clear();
                for index in lto.generated.drain(..) {
                    active[index] = false;
                }
                // Retirement can make an earlier discarded native COMDAT eligible.
                // Rebuild both COMDAT selection and the extraction cache.
                processed = 0;
                comdats.clear();
                native.clear();
                referenced.clear();
                select_comdats(&mut objects, &active, &mut HashSet::new());
                // Recompute after retiring generated objects: the previous merged
                // symbol table can hide a native definition behind an LTO winner.
                let (native_defs, _) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut Vec::new(),
                    &lto,
                    archive_pool.as_deref(),
                )?;
                let native = native_defs
                    .iter()
                    .filter(|(_, (oi, _))| active[*oi])
                    .map(|(name, &(oi, si))| {
                        let symbol = &objects[oi].symbols[si];
                        (
                            (*name).to_owned(),
                            crate::lto::NativeDefinition {
                                rank: if symbol.weak() {
                                    0
                                } else if symbol.common() {
                                    1
                                } else {
                                    2
                                },
                                order: input_order[&objects[oi].name],
                            },
                        )
                    })
                    .collect();
                let skipped = lazy
                    .iter()
                    .enumerate()
                    .filter(|(i, m)| !extraction.is_selected(*i) && bald_llvm_lto::is_bitcode(m.bytes))
                    .map(|(_, m)| m.name.to_owned())
                    .collect::<Vec<_>>();
                let visible = roots
                    .iter()
                    .chain(&opts.undefined)
                    .chain(&opts.export_if_defined)
                    .cloned()
                    .chain(
                        objects
                            .iter()
                            .enumerate()
                            .filter(|(i, _)| active[*i])
                            .flat_map(|(_, o)| {
                                o.symbols
                                    .iter()
                                    .filter(|s| !s.local())
                                    .map(|s| s.name.to_owned())
                            }),
                    )
                    .collect();
                timer.phase("wasm-lto-prepare");
                let generated = lto.compile(
                    opts,
                    // Reuse this link's bounded archive-pool policy, including its
                    // environment override. Direct-only links use the common
                    // topology policy; LLVM starts workers only for available tasks.
                    archive_pool.as_ref().map_or_else(
                        || bald_pool::threads(environment, opts.threads),
                        |pool| pool.current_num_threads(),
                    ),
                    crate::lto::Resolution {
                        native: &native,
                        input_order: &input_order,
                        visible: &visible,
                    },
                    &skipped,
                    diagnostics,
                )?;
                timer.phase("wasm-lto-worker");
                // Generated definitions can retire or disappear on later rounds.
                // Rebuild from authoritative native/IR state after the first LTO;
                // never retain speculative roots or pre-codegen references here.
                incremental_needed = false;
                if opts.lto_worker.index_only {
                    return Ok(None);
                }
                for (index, bytes) in generated.into_iter().enumerate() {
                    let bytes = storage.retain(bytes);
                    lto.generated.push(objects.len());
                    objects.push(crate::reports::parse(
                        opts,
                        format!("<LTO object {index}>"),
                        bytes,
                    )?);
                    active.push(true);
                }
            } else {
                let mut duplicate_warnings = Vec::new();
                if let Some(slots) = retained_definitions {
                    break (
                        Definitions::Interned { names, slots },
                        BTreeMap::new(),
                        duplicate_warnings,
                    );
                }
                let (defs, variants) = definitions(
                    &objects,
                    &active,
                    opts,
                    &mut duplicate_warnings,
                    &lto,
                    archive_pool.as_deref(),
                )?;
                break (defs, variants, duplicate_warnings);
            }
        };
        Ok::<_, anyhow::Error>(Some(resolved))
    })?;
    let Some((mut defs, variants, duplicate_warnings)) = resolved else {
        return Ok(Linked::new(Vec::new()));
    };
    drop(member_definitions);
    drop(member_ids);
    drop(parsed_members);
    let mut effective_opts;
    let opts = if opts.wrap.is_empty() {
        opts
    } else {
        effective_opts = opts.clone();
        effective_opts.wrap.retain(|name| {
            objects
                .iter()
                .enumerate()
                .any(|(i, o)| active[i] && o.symbols.iter().any(|s| !s.local() && s.name == *name))
        });
        &effective_opts
    };
    crate::reports::extracted(opts, &extraction_rows)?;
    timer.phase("wasm-resolution");
    // Archive closure is complete; release metadata for unused bitcode members.
    drop(lazy);
    let mut definition_stubs = HashSet::new();
    let mut suppressed_exports = HashSet::new();
    for warning in duplicate_warnings {
        diagnostics.warn(format_args!("{warning}"));
    }
    for (name, resolution) in variants {
        if resolution.primary_loses {
            suppressed_exports.insert(name.clone());
        }
        for refs in resolution.stubs {
            diagnostics.warn(format_args!("function signature mismatch for {name}; calls through the incompatible variant will trap"));
            for r in refs {
                make_signature_stub(&mut objects, r, storage)?;
                definition_stubs.insert(r);
            }
        }
    }
    roots.retain(|name| !suppressed_exports.contains(name));
    let features = crate::features::collect(opts, &objects, &active)?;
    crate::wrap::apply(opts, &mut objects, &mut active, &mut defs, storage)?;
    normalize_import_signatures(&mut objects, &active, &defs)?;
    if opts.relocatable {
        recover_signature_mismatches(&mut objects, &active, &defs, diagnostics, storage, None, None)?;
        timer.phase("wasm-partial-prepare");
        let result = crate::partial::link(opts, &objects, &active, &defs, &roots);
        timer.phase("wasm-partial-link");
        return result.map(Linked::new);
    }
    let memory64 = opts.memory64.unwrap_or_else(|| {
        objects
            .iter()
            .enumerate()
            .any(|(i, o)| active[i] && o.memory64)
            || (!active.iter().any(|a| *a) && libraries.iter().any(|lib| lib.memory64))
    });
    for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        ensure!(
            object.memory64 == memory64,
            "memory width mismatch in {}",
            object.name
        );
    }
    // Data-only and hand-written LLVM objects may retain a table32
    // placeholder even when the compiled code uses table64. A wide table is
    // required if any input requests it; final instruction validation checks
    // that live code agrees with the selected table type.
    let table64 = objects
        .iter()
        .enumerate()
        .filter(|(i, _)| active[*i])
        .any(|(_, object)| {
            object
                .tables
                .iter()
                .any(|table| table.name == crate::tables::INDIRECT && table.ty == 4)
        });
    for library in &libraries {
        ensure!(
            library.memory64 == memory64,
            "memory width mismatch in shared library {}",
            library.name
        );
    }
    let pointer_type = if memory64 { 0x7e } else { 0x7f };
    let address_limit = if memory64 {
        u64::MAX
    } else {
        u64::from(u32::MAX)
    };
    let mut linker_names: BTreeSet<String> = [
        "__heap_base",
        "__heap_end",
        "__data_end",
        "__global_base",
        "__stack_low",
        "__stack_high",
        "__dso_handle",
        "__wasm_first_page_end",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect();
    if opts.pic() {
        for name in [
            "__heap_base",
            "__heap_end",
            "__stack_low",
            "__stack_high",
            "__wasm_first_page_end",
        ] {
            linker_names.remove(name);
        }
    }
    let mut section_bounds = HashMap::new();
    for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for section in &object.data_names {
            if !section.is_empty()
                && section
                    .bytes()
                    .all(|c| c.is_ascii_alphanumeric() || c == b'_')
                && !section.as_bytes()[0].is_ascii_digit()
            {
                for prefix in ["__start_", "__stop_"] {
                    let symbol = format!("{prefix}{section}");
                    linker_names.insert(symbol.clone());
                    section_bounds.insert(symbol, *section);
                }
            }
        }
    }
    linker_names.retain(|name| !defs.contains_key(name.as_str()));
    let synthetic_object = objects.len();
    if !linker_names.is_empty() {
        let mut symbols = Vec::new();
        uint(&mut symbols, linker_names.len() as u32);
        for name_ in &linker_names {
            symbols.push(1);
            uint(&mut symbols, 0x204);
            name(&mut symbols, name_);
            uint(&mut symbols, 0);
            uint(&mut symbols, 0);
            uint(&mut symbols, 0);
        }
        let mut metadata = Vec::new();
        name(&mut metadata, "linking");
        uint(&mut metadata, 2);
        metadata.push(8);
        blob(&mut metadata, &symbols);
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        section(&mut bytes, 0, &metadata);
        objects.push(crate::reports::parse(
            opts,
            "<linker-defined symbols>".into(),
            storage.retain(bytes),
        )?);
        active.push(true);
        for (si, symbol) in objects[synthetic_object].symbols.iter().enumerate() {
            defs.insert(symbol.name, (synthetic_object, si));
        }
    }
    let mut resolution_cache = crate::values::ResolutionCache::new(
        objects
            .iter()
            .enumerate()
            .map(|(i, o)| if active[i] { o.symbols.len() } else { 0 }),
    );
    // Selection already proves that each winning definition resolves to
    // itself. Reuse that proof instead of hashing its spelling again. Wrapped
    // aliases may retain a key that differs from the target's current name.
    for (&name, &r) in defs.iter() {
        let symbol = &objects[r.0].symbols[r.1];
        if opts.wrap.is_empty() || symbol.local() || symbol.name == name {
            resolution_cache.set(r, r);
        }
    }
    let resolved_aliases = archive_pool.as_deref().filter(|pool| {
        pool.current_num_threads() > 1
            && objects.iter().map(|o| o.symbols.len()).sum::<usize>() >= 16 * 1024
    }).map(|pool| resolution_cache.prefill(pool, |r| resolve(&objects, &defs, r)));
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, s)| !s.local() && matches!(s.kind, 2 | 4 | 5))
        {
            let target = resolution_cache.resolve((i, si), || resolve(&objects, &defs, (i, si)));
            let other = &objects[target.0].symbols[target.1];
            ensure!(s.kind == other.kind, "symbol kind mismatch for {}", s.name);
            if s.kind == 5 {
                ensure!(
                    o.table_types[s.index as usize].compatible(
                        &objects[target.0].table_types[other.index as usize],
                        &s.name,
                        &o.type_info,
                        &objects[target.0].type_info
                    ),
                    "table type mismatch for {}",
                    s.name
                );
            }
            if s.kind == 4 {
                let ty = |object: &Object, index: usize| {
                    if index < object.tag_imports.len() {
                        object.tag_imports[index].ty
                    } else {
                        object.tags[index - object.tag_imports.len()]
                    }
                };
                ensure!(
                    o.type_info.equivalent(
                        ty(o, s.index as usize),
                        &objects[target.0].type_info,
                        ty(&objects[target.0], other.index as usize)
                    ),
                    "tag type mismatch for {}",
                    s.name
                );
            }
            if s.kind == 2 {
                let ty = |object: &Object, index: usize| {
                    if index < object.globals.len() {
                        object.globals[index].ty
                    } else {
                        object.global_types[index - object.globals.len()]
                    }
                };
                ensure!(
                    crate::types::same_value(
                        ty(o, s.index as usize),
                        &o.type_info,
                        ty(&objects[target.0], other.index as usize),
                        &objects[target.0].type_info
                    ),
                    "global type mismatch for {}",
                    s.name
                );
            }
        }
    }
    let mut signature_stubs = recover_signature_mismatches(
        &mut objects,
        &active,
        &defs,
        diagnostics,
        storage,
        Some(&resolution_cache),
        resolved_aliases.as_deref(),
    )?;
    drop(resolved_aliases);
    signature_stubs.extend(definition_stubs);
    let runtime_names = ["__wasm_init_tls", "__tls_base", "__tls_size", "__tls_align"];
    let mut runtime_exports = BTreeSet::new();
    let mut exports: BTreeMap<String, Ref> = BTreeMap::new();
    let mut want_ctors = opts.pic();
    for name in roots {
        if opts.pic() && name == "__wasm_apply_data_relocs" && !defs.contains_key(name.as_str()) {
            continue;
        }
        if opts.shared_memory
            && runtime_names.contains(&name.as_str())
            && !defs.contains_key(name.as_str())
        {
            runtime_exports.insert(name);
            continue;
        }
        if name == "__wasm_call_ctors" && !defs.contains_key(name.as_str()) {
            want_ctors = true;
            continue;
        }
        exports.insert(
            crate::wrap::export_name(opts, &name),
            *defs
                .get(name.as_str())
                .with_context(|| format!("exported symbol not defined: {name}"))?,
        );
    }
    if opts.shared_memory && opts.export_all {
        runtime_exports.extend(runtime_names.map(str::to_owned));
    }
    for name in opts
        .export_if_defined
        .iter()
        .filter(|name| !suppressed_exports.contains(*name))
    {
        if name == "__wasm_call_ctors" && !defs.contains_key(name.as_str()) {
            want_ctors = true;
            continue;
        }
        if opts.shared_memory
            && runtime_names.contains(&name.as_str())
            && !defs.contains_key(name.as_str())
        {
            runtime_exports.insert(name.clone());
            continue;
        }
        if let Some(&r) = defs.get(name.as_str()) {
            add_export(&mut exports, crate::wrap::export_name(opts, name), r)?;
        }
    }
    let mut queue: Vec<Ref> = exports
        .values()
        .copied()
        .chain(
            opts.undefined
                .iter()
                .filter_map(|name| defs.get(name.as_str()).copied()),
        )
        .collect();
    let dtors = defs.get("__wasm_call_dtors").copied();
    if let Some(r) = dtors {
        ensure!(
            function_signature_is(&objects, r, &[])?,
            "destructor dispatcher must have type () -> ()"
        );
        queue.push(r);
    }
    timer.phase("wasm-roots");
    // Archive extraction, LTO, and synthetic object creation are complete: the
    // object/item indices remain stable throughout reachability.
    let resolve = |r| resolution_cache.resolve(r, || crate::link::resolve(&objects, &defs, r));
    // Static output orders functions, symbols and data independently of GC
    // discovery. Keep the ordered representation for PIC diagnostics/GOTs and
    // small links, whose sparse lists are cheaper than scanning all slots.
    let dense_reachability = !opts.pic()
        && objects.iter().map(|object| object.symbols.len()).sum::<usize>() >= 16 * 1024;
    let mut live_code = Reachable::new(objects.iter().map(|object| object.code.len()), dense_reachability);
    let mut live_data = Reachable::new(objects.iter().map(|object| object.data.len()), dense_reachability);
    let mut live_globals = BTreeSet::new();
    let mut live_tags = BTreeSet::new();
    let mut constructors = Vec::new();
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in o.symbols.iter().enumerate() {
            if s.kind == 3 || o.discarded(s) {
                continue;
            }
            let export = !(opts.pic() && i == synthetic_object && s.name != "__dso_handle")
                && !s.undefined()
                && !s.local()
                && (s.flags & 0x20 != 0
                    || opts.export_all
                    || (opts.export_dynamic && s.flags & 4 == 0));
            // Deliberately honor local NO_STRIP as well as global retention.
            // See the minimized compatibility test and PARITY.md policy note.
            let keep = s.flags & 0x80 != 0 || (!opts.gc && s.kind == 5);
            if !export && !keep {
                continue;
            }
            let r = resolve((i, si));
            if export {
                add_export(
                    &mut exports,
                    crate::wrap::output_name(opts, &s.name).into(),
                    r,
                )?;
                queue.push(r);
            }
            if keep {
                queue.push(r);
            }
        }
        // Explicit export indices include imported functions. Preserve the
        // first matching alias, including symbols skipped by the root scan.
        let mut export_symbols = Vec::new();
        if !o.exports.is_empty() {
            export_symbols.resize(o.imports.len() + o.functions.len(), None);
            for (si, symbol) in o.symbols.iter().enumerate().filter(|(_, s)| s.kind == 0) {
                if let Some(slot) = export_symbols.get_mut(symbol.index as usize) {
                    slot.get_or_insert(si);
                }
            }
        }
        for (name, index) in &o.exports {
            let si = export_symbols
                .get(*index as usize)
                .copied()
                .flatten()
                .context("export has no function symbol")?;
            let r = resolve((i, si));
            add_export(&mut exports, crate::wrap::export_name(opts, name), r)?;
            queue.push(r);
        }
        for (_, element) in o.runtime_elements() {
            for value in &element.values {
                for &(_, si) in &value.symbols {
                    queue.push((i, si as usize));
                }
            }
        }
        for &(priority, si) in &o.constructors {
            if o.discarded(&o.symbols[si]) {
                continue;
            }
            let r = resolve((i, si));
            ensure!(
                function_signature_is(&objects, r, &[])?,
                "constructor must have type () -> ()"
            );
            constructors.push((priority, r));
            queue.push(r);
        }
        for (ci, c) in o.code.iter().enumerate() {
            if !opts.gc && !c.discarded {
                live_code.insert((i, ci));
                queue.extend(
                    o.relocs(c)
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index())),
                );
            }
        }
        if !opts.gc {
            for (ti, discarded) in o.discarded_tags.iter().enumerate() {
                if !discarded {
                    live_tags.insert((i, ti));
                }
            }
            for (gi, global) in o.defined_globals.iter().enumerate() {
                if global.discarded {
                    continue;
                }
                live_globals.insert((i, gi));
                for reference in &o.global_refs[gi] {
                    if reference.kind != 6 {
                        queue.push((i, o.initializer_symbol(reference)?));
                    }
                }
                queue.extend(
                    o.relocs(global)
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index())),
                );
            }
        }
        for (di, d) in o.data.iter().enumerate() {
            if (!opts.gc || d.retain) && !d.discarded {
                live_data.insert((i, di));
                queue.extend(
                    o.relocs(d)
                        .iter()
                        .filter(|r| r.kind != 6)
                        .map(|r| (i, r.index())),
                );
            }
        }
    }
    let mut live_symbols = Reachable::new(objects.iter().map(|object| object.symbols.len()), dense_reachability);
    if let Some(pool) = archive_pool.as_deref().filter(|pool| {
        opts.gc && dense_reachability && pool.current_num_threads() > 1
    }) {
        // Parallel prefill has resolved every selected symbol. Freeze the
        // entries while workers share them, then retain the cache for layout.
        let frozen = resolution_cache.freeze();
        let complete = reachability::mark(
            &objects, &active, &defs, &frozen, synthetic_object, &section_bounds,
            &queue, pool, &mut live_symbols, &mut live_code, &mut live_data,
            &mut live_globals, &mut live_tags,
        );
        resolution_cache = frozen.thaw();
        if complete { queue.clear(); }
    }
    // Failed proofs leave the original roots and memberships intact, so the
    // ordered walk still selects the established first diagnostic.
    let resolve = |r| resolution_cache.resolve(r, || crate::link::resolve(&objects, &defs, r));
    while let Some(r) = queue.pop() {
        let r = resolve(r);
        if !live_symbols.insert(r) {
            continue;
        }
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        if s.undefined() {
            continue;
        }
        ensure!(
            !o.discarded(s),
            "reference to discarded COMDAT local symbol {}",
            s.name
        );
        if r.0 == synthetic_object
            && let Some(section) = section_bounds.get(s.name)
        {
            for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                for (di, name) in object.data_names.iter().enumerate() {
                    let chunk = &object.data[di];
                    if name == section && !chunk.discarded && live_data.insert((oi, di)) {
                        queue.extend(
                            object
                                .relocs(chunk)
                                .iter()
                                .filter(|rel| rel.kind != 6)
                                .map(|rel| (oi, rel.index())),
                        );
                    }
                }
            }
        }
        if s.common() || s.absolute() {
            continue;
        }
        let chunk = match s.kind {
            0 => {
                let ci = s.index as usize - o.imports.len();
                if !live_code.insert((r.0, ci)) {
                    continue;
                }
                &o.code[ci]
            }
            1 => {
                let di = s.index as usize;
                if !live_data.insert((r.0, di)) {
                    continue;
                }
                &o.data[di]
            }
            4 => {
                live_tags.insert((r.0, s.index as usize - o.tag_imports.len()));
                continue;
            }
            2 => {
                let gi = s.index as usize - o.globals.len();
                if !live_globals.insert((r.0, gi)) {
                    continue;
                }
                for reference in &o.global_refs[gi] {
                    if reference.kind != 6 {
                        queue.push((r.0, o.initializer_symbol(reference)?));
                    }
                }
                &o.defined_globals[gi]
            }
            5 => continue,
            _ => bail!("unsupported live symbol {}", s.name),
        };
        queue.extend(
            o.relocs(chunk)
                .iter()
                .filter(|r| r.kind != 6)
                .map(|rel| (r.0, rel.index())),
        );
    }
    if opts.shared {
        // Live public weak definitions must remain available to the loader,
        // including when symbolic binding removes their GOT imports.
        for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
            for (si, symbol) in object.symbols.iter().enumerate() {
                let r = (oi, si);
                if symbol.undefined()
                    || !symbol.weak()
                    || symbol.flags & 4 != 0
                    || object.discarded(symbol)
                    || resolve(r) != r
                {
                    continue;
                }
                let live = live_symbols.contains(&r)
                    || match symbol.kind {
                        0 => {
                            live_code.contains(&(oi, symbol.index as usize - object.imports.len()))
                        }
                        1 if !symbol.common() && !symbol.absolute() => {
                            live_data.contains(&(oi, symbol.index as usize))
                        }
                        2 => live_globals
                            .contains(&(oi, symbol.index as usize - object.globals.len())),
                        4 => live_tags
                            .contains(&(oi, symbol.index as usize - object.tag_imports.len())),
                        _ => false,
                    };
                if live {
                    live_symbols.insert(r);
                    add_export(&mut exports, symbol.name.to_owned(), r)?;
                }
            }
        }
    }
    let mut types = crate::types::Types::default();
    let mut type_maps = vec![Vec::new(); objects.len()];
    for (i, o) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        type_maps[i] = types.intern_input(&o.type_info)?;
    }
    let void_type = types.intern(&[0x60, 0, 0])?;
    let tls_type = if opts.shared_memory {
        types.intern(&[0x60, 1, pointer_type, 0])?
    } else {
        void_type
    };
    timer.phase("wasm-gc");
    let mut imports = Vec::<(Import, u32)>::new();
    let mut import_ids = HashMap::new();
    crate::reports::garbage_collection(opts, &objects, &active, &live_code, &live_data);
    let symbols = live_symbols.into_sorted_positions();
    let mut values = crate::values::SymbolValues::for_sorted_keys(objects.len(), &symbols);
    let mut synthetic_globals = Vec::new();
    let mut synthetic_global_ids = HashMap::new();
    let mut weak_functions = Vec::new();
    let mut tag_imports = Vec::<(Import, u32)>::new();
    let mut tag_import_ids = HashMap::new();
    let mut global_imports = Vec::<Import>::new();
    let mut global_import_ids = HashMap::new();
    let mut dynamic_got = BTreeMap::new();
    let mut synthetic_refs = Vec::new();
    if opts.pic() {
        for (name, mutable) in [
            ("__memory_base", false),
            ("__table_base", false),
            ("__stack_pointer", true),
        ] {
            global_import_ids.insert(("env", name), global_imports.len() as u32);
            global_imports.push(Import {
                module: "env".into(),
                name: name.into(),
                ty: u32::from(pointer_type) | (u32::from(mutable) << 8),
            });
        }
    }
    if opts.pic() && memory64 && !table64 {
        global_imports.push(Import {
            module: "env".into(),
            name: "__table_base32".into(),
            ty: 0x7f,
        });
    }
    let warn_unresolved = opts.warn_unresolved && !opts.ignore_undefined && !opts.import_dynamic;
    let mut warned = BTreeSet::new();
    let mut warn = |symbol: &Symbol, object: &Object| {
        if warn_unresolved && !symbol.weak() && warned.insert(symbol.name.to_owned()) {
            diagnostics.warn(format_args!(
                "undefined symbol: {} (in {})",
                symbol.name, object.name
            ));
        }
    };
    let mut unresolved_errors = BTreeSet::new();
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        if !s.undefined() {
            continue;
        }
        if let Some(&index) = shared_definitions.get(s.name) {
            let library = &libraries[index];
            let export = &library.exports[s.name];
            ensure!(
                export.flags & 0x100 == 0
                    || (opts.shared_memory && s.kind == 1 && s.flags & 0x100 != 0),
                "dynamic TLS import {} requires a TLS declaration and --shared-memory",
                s.name
            );
            let compatible = match s.kind {
                0 => {
                    export.kind == wasmparser::ExternalKind::Func
                        && (!opts.check_shared_signatures
                            || library.types.equivalent(
                                export.type_index,
                                &o.type_info,
                                function_type_index(&objects, *r)?,
                            ))
                }
                1 => {
                    export.kind == wasmparser::ExternalKind::Global
                        && export.ty == u32::from(pointer_type)
                }
                2 => {
                    export.kind == wasmparser::ExternalKind::Global
                        && crate::types::same_value(
                            export.ty,
                            &library.types,
                            o.globals[s.index as usize].ty,
                            &o.type_info,
                        )
                }
                4 => {
                    export.kind == wasmparser::ExternalKind::Tag
                        && library.types.equivalent(
                            export.type_index,
                            &o.type_info,
                            o.tag_imports[s.index as usize].ty,
                        )
                }
                _ => false,
            };
            ensure!(
                compatible,
                "shared-library symbol type mismatch for {} in {}",
                s.name,
                library.name
            );
        }
        match (s.kind, s.name) {
            (0, "__wasm_call_ctors") => want_ctors = true,
            (0, "__wasm_apply_data_relocs") if opts.pic() => {
                ensure!(
                    function_signature_is(&objects, *r, &[])?,
                    "invalid __wasm_apply_data_relocs signature"
                );
            }
            (2, name @ ("__memory_base" | "__table_base" | "__stack_pointer")) if opts.pic() => {
                // LLVM objects may declare base globals mutable. The PIC ABI
                // supplies immutable bases; the stack pointer remains mutable.
                let index = global_import_ids[&("env", name)];
                ensure!(
                    o.globals[s.index as usize].ty & 0xff == u32::from(pointer_type)
                        && (name != "__stack_pointer"
                            || o.globals[s.index as usize].ty & 0x100 != 0),
                    "invalid PIC global type for {name} in {}: {:#x}, expected {:#x}",
                    o.name,
                    o.globals[s.index as usize].ty,
                    global_imports[index as usize].ty
                );
                values.insert(*r, u64::from(index));
            }
            (0, "__wasm_init_tls") if opts.shared_memory => {
                ensure!(
                    function_signature_is(
                        &objects,
                        *r,
                        &[if memory64 {
                            wasmparser::ValType::I64
                        } else {
                            wasmparser::ValType::I32
                        }]
                    )?,
                    "invalid __wasm_init_tls signature"
                );
            }
            (
                2,
                name @ ("__stack_pointer" | "__memory_base" | "__table_base" | "__tls_base"
                | "__tls_size" | "__tls_align"),
            ) => {
                ensure!(
                    opts.shared_memory || !matches!(name, "__tls_size" | "__tls_align"),
                    "{name} requires --shared-memory"
                );
                let mutable = o.globals[s.index as usize].ty & 0x100 != 0;
                if opts.shared_memory && name.starts_with("__tls_") {
                    ensure!(
                        mutable == (name == "__tls_base"),
                        "invalid mutability for {name}"
                    );
                }
                ensure!(
                    o.globals[s.index as usize].ty
                        == u32::from(pointer_type) | (u32::from(mutable) << 8),
                    "invalid {name} type: {:#x}",
                    o.globals[s.index as usize].ty
                );
                let next = synthetic_globals.len() as u32;
                let id = *synthetic_global_ids
                    .entry(name.to_owned())
                    .or_insert_with(|| {
                        synthetic_globals.push((name.to_owned(), mutable));
                        next
                    });
                ensure!(
                    name != "__stack_pointer" || mutable,
                    "stack pointer must be mutable"
                );
                ensure!(
                    synthetic_globals[id as usize].1 == mutable,
                    "global type mismatch for {name}"
                );
                synthetic_refs.push((*r, id));
            }
            (5, "__indirect_function_table") => {}
            (5, _) => {
                if !(opts.allow_undefined
                    || opts.import_dynamic
                    || opts.allowed_undefined.contains(s.name)
                    || o.tables[s.index as usize].module != "env")
                {
                    unresolved_errors
                        .insert(format!("undefined symbol: {} (in {})", s.name, o.name));
                }
            }
            (1, name) if linker_names.contains(name) => {}
            (1, _)
                if (s.weak() && !opts.pic())
                    || (!opts.import_dynamic
                        && (opts.ignore_undefined
                            || warn_unresolved
                            || opts.allowed_undefined.contains(s.name))) =>
            {
                if !opts.allowed_undefined.contains(s.name) {
                    warn(s, o);
                }
                values.insert(*r, 0);
            }
            (1, _) if opts.import_dynamic => {
                let key = ("GOT.mem", s.name);
                let index = *global_import_ids.entry(key).or_insert_with(|| {
                    let index = global_imports.len() as u32;
                    global_imports.push(Import {
                        module: "GOT.mem".into(),
                        name: s.name,
                        ty: 0x100 | u32::from(pointer_type),
                    });
                    index
                });
                dynamic_got.insert(*r, index);
                values.insert(*r, 0);
            }
            (0, _)
                if (s.weak() && !opts.pic())
                    || ((opts.ignore_undefined || warn_unresolved)
                        && !opts.allow_undefined
                        && !opts.allowed_undefined.contains(s.name)
                        && !stubs.contains_key(s.name)
                        && s.flags & 0x40 == 0
                        && o.imports[s.index as usize].module == "env") =>
            {
                warn(s, o);
                weak_functions.push((*r, type_maps[r.0][o.imports[s.index as usize].ty as usize]));
            }

            (0, _)
                if opts.allow_undefined
                    || opts.import_dynamic
                    || opts.allowed_undefined.contains(s.name)
                    || stubs.contains_key(s.name)
                    || s.flags & 0x40 != 0
                    || o.imports[s.index as usize].module != "env" =>
            {
                ensure!(
                    !s.weak() || opts.pic(),
                    "undefined weak function {} is unsupported",
                    s.name
                );
                let import = &o.imports[s.index as usize];
                let ty = type_maps[r.0][import.ty as usize];
                let key = (import.module, import.name);
                let index = if let Some(&(index, old_ty)) = import_ids.get(&key) {
                    ensure!(old_ty == ty, "import signature mismatch for {}", s.name);
                    index
                } else {
                    let index = imports.len() as u32;
                    import_ids.insert(key, (index, ty));
                    imports.push((import.clone(), ty));
                    index
                };
                values.insert(*r, u64::from(index));
            }
            (2, _)
                if opts.allow_undefined
                    || opts.import_dynamic
                    || opts.allowed_undefined.contains(s.name)
                    || o.globals[s.index as usize].module != "env" =>
            {
                let import = &o.globals[s.index as usize];
                let ty = crate::types::remap_value(import.ty, &type_maps[r.0])?;
                let key = (import.module, import.name);
                let index = if let Some(&index) = global_import_ids.get(&key) {
                    ensure!(
                        global_imports[index as usize].ty == ty,
                        "global import type mismatch for {}",
                        s.name
                    );
                    index
                } else {
                    let index = global_imports.len() as u32;
                    global_import_ids.insert(key, index);
                    global_imports.push(Import {
                        ty,
                        ..import.clone()
                    });
                    index
                };
                values.insert(*r, u64::from(index));
            }
            (4, _)
                if opts.allow_undefined
                    || opts.import_dynamic
                    || opts.allowed_undefined.contains(s.name)
                    || o.tag_imports[s.index as usize].module != "env" =>
            {
                let import = &o.tag_imports[s.index as usize];
                let ty = type_maps[r.0][import.ty as usize];
                let key = (import.module, import.name);
                let index = if let Some(&index) = tag_import_ids.get(&key) {
                    ensure!(
                        tag_imports[index as usize].1 == ty,
                        "tag type mismatch for {}",
                        s.name
                    );
                    index
                } else {
                    let index = tag_imports.len() as u32;
                    tag_import_ids.insert(key, index);
                    tag_imports.push((import.clone(), ty));
                    index
                };
                values.insert(*r, u64::from(index));
            }
            _ => {
                unresolved_errors.insert(format!("undefined symbol: {} (in {})", s.name, o.name));
            }
        }
    }
    ensure!(
        unresolved_errors.is_empty(),
        "{}",
        diagnostics
            .apply_error_limit(unresolved_errors.into_iter().collect())
            .join("\n")
    );
    if opts.pic() {
        for (oi, ci) in live_code.iter() {
            ensure!(
                !objects[oi]
                    .relocs(&objects[oi].code[ci])
                    .iter()
                    .any(|r| matches!(r.kind, 1..=5 | 14..=16 | 18 | 19)),
                "PIC output requires position-independent code; compile with -fPIC"
            );
        }
        ensure!(
            opts.shared_memory
                || !symbols
                    .iter()
                    .any(|r| objects[r.0].symbols[r.1].flags & 0x100 != 0),
            "PIC TLS requires --shared-memory"
        );
        let mut imported_addresses = BTreeSet::new();
        for (oi, chunk) in live_code
            .iter()
            .map(|(oi, ci)| (oi, &objects[oi].code[ci]))
            .chain(
                live_data
                    .iter()
                    .map(|(oi, di)| (oi, &objects[oi].data[di])),
            )
        {
            ensure!(
                !chunk.tls || opts.shared_memory,
                "PIC TLS requires --shared-memory"
            );
            for rel in objects[oi].relocs(chunk) {
                if !matches!(rel.kind, 2 | 5 | 7 | 13 | 16 | 19) {
                    continue;
                }
                let r = resolve((oi, rel.index()));
                let s = &objects[r.0].symbols[r.1];
                if matches!(s.kind, 0 | 1)
                    && !s.absolute()
                    && (s.undefined()
                        || (opts.shared && !opts.symbolic && !s.local() && s.flags & 4 == 0))
                    && !dynamic_got.contains_key(&r)
                {
                    imported_addresses.insert(r);
                }
            }
        }
        for r in imported_addresses {
            let s = &objects[r.0].symbols[r.1];
            if !s.undefined() {
                // Even --no-export-dynamic must expose definitions needed by GOT lookup.
                add_export(
                    &mut exports,
                    crate::wrap::output_name(opts, &s.name).into(),
                    r,
                )?;
            }
            let index = global_imports.len() as u32;
            global_imports.push(Import {
                module: if s.kind == 0 { "GOT.func" } else { "GOT.mem" }.into(),
                name: s.name,
                ty: 0x100 | u32::from(pointer_type),
            });
            dynamic_got.insert(r, index);
        }
    }

    if opts.shared_memory {
        for (name, mutable) in [
            ("__tls_base", true),
            ("__tls_size", false),
            ("__tls_align", false),
        ] {
            if !synthetic_global_ids.contains_key(name) {
                synthetic_global_ids.insert(name.to_owned(), synthetic_globals.len() as u32);
                synthetic_globals.push((name.to_owned(), mutable));
            }
        }
    }
    for (r, index) in synthetic_refs {
        values.insert(r, u64::from(global_imports.len() as u32 + index));
    }
    timer.phase("wasm-imports");
    let functions = live_code.into_sorted_positions();
    let mut function_ids =
        RaggedTable::filled(objects.iter().map(|object| object.code.len()), None);
    for (index, &(oi, ci)) in functions.iter().enumerate() {
        function_ids[oi][ci] = Some(imports.len() as u32 + index as u32);
    }
    let mut data: Vec<_> = live_data.into_positions();
    data.retain(|&(oi, di)| !objects[oi].runtime_data(di));
    let retained_dwarf = crate::dwarf::protected_objects(
        opts,
        &objects,
        (0..objects.len()).filter(|&i| active[i]),
        resolve,
    );
    let segment_limits = crate::dwarf::SegmentLimits::new(&objects, &functions, &retained_dwarf)?;
    let mut passive_data: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(oi, o)| {
            (0..o.data.len())
                .filter(|&di| o.runtime_data(di))
                .map(move |di| (oi, di))
        })
        .collect();
    crate::dwarf::order_segments(&mut passive_data, |key| segment_limits.data(key));
    let passive_ids: HashMap<_, _> = passive_data
        .iter()
        .enumerate()
        .map(|(index, &key)| (key, index as u32))
        .collect();
    let mut passive_elements: Vec<_> = objects
        .iter()
        .enumerate()
        .filter(|(oi, _)| active[*oi])
        .flat_map(|(oi, o)| o.runtime_elements().map(move |(ei, e)| (oi, ei, e)))
        .collect();
    crate::dwarf::order_segments(&mut passive_elements, |&(oi, ei, _)| {
        segment_limits.element(&(oi, ei))
    });
    let element_ids: HashMap<_, _> = passive_elements
        .iter()
        .enumerate()
        .map(|(index, &(oi, ei, _))| ((oi, ei), index as u32))
        .collect();
    let data_class = |&(oi, di): &Ref| {
        (
            !objects[oi].data[di].tls,
            objects[oi].data_names[di].starts_with(".bss"),
        )
    };
    crate::data_order::by_class_and_name(
        &mut data, data_class, |(oi, di)| objects[oi].data_names[di], archive_pool.as_deref(),
    );
    let mut strings = crate::strings::Strings::new(opts, &objects, &data)?;
    let mut data_addrs = RaggedTable::filled(objects.iter().map(|object| object.data.len()), None);
    let data_start = opts.global_base.unwrap_or(if opts.stack_first {
        opts.stack_size
    } else {
        1024
    });
    ensure!(
        !opts.stack_first || data_start >= opts.stack_size,
        "global base overlaps stack"
    );
    let tls_alignment = data
        .iter()
        .filter_map(|&(oi, di)| {
            objects[oi].data[di]
                .tls
                .then_some(objects[oi].data[di].alignment())
        })
        .max()
        .unwrap_or(0);
    let tls_base = align(data_start, tls_alignment)?;
    let mut memory_end = tls_base;
    let mut tls_end = tls_base;
    for &(i, di) in &data {
        let d = &objects[i].data[di];
        // Native string pools only admit segments carrying the string flag.
        // Other data needs no sparse-index lookup here or during relocation.
        if objects[i].data_strings[di] && let Some(pool) = strings.pool((i, di)) {
            if strings.pools[pool].base.is_none() {
                strings.pools[pool].base = Some(memory_end);
                memory_end = memory_end
                    .checked_add(strings.pools[pool].bytes.len() as u64)
                    .context("string pool overflow")?;
            }
            data_addrs[i][di] = Some(strings.address((i, di), 0).unwrap());
            continue;
        }
        memory_end = align(memory_end, d.alignment())?;
        data_addrs[i][di] = Some(memory_end);
        memory_end = memory_end
            .checked_add(d.bytes.len().try_into()?)
            .context("linear memory overflow")?;
        if d.tls {
            tls_end = memory_end;
        }
    }
    let tls_size = tls_end - tls_base;
    let mut commons = BTreeMap::new();
    for &r in &symbols {
        let symbol = &objects[r.0].symbols[r.1];
        if !symbol.common() {
            continue;
        }
        let mut size = symbol.size;
        let mut alignment = symbol.alignment;
        for (_, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
            for s in &object.symbols {
                if s.common() && s.name == symbol.name {
                    size = size.max(s.size);
                    alignment = alignment.max(s.alignment);
                }
            }
        }
        ensure!(
            size <= u64::from(u32::MAX),
            "common data exceeds section size limit"
        );
        memory_end = align(memory_end, alignment)?;
        commons.insert(r, (memory_end, size));
        memory_end = memory_end
            .checked_add(size)
            .context("common allocation overflow")?;
    }
    let init_flag = if opts.shared_memory {
        memory_end = align(memory_end, 2)?;
        let flag = memory_end;
        memory_end = memory_end
            .checked_add(4)
            .context("initialization flag overflow")?;
        flag
    } else {
        0
    };
    let data_end = memory_end;
    let stack_bottom = if opts.stack_first {
        0
    } else {
        align(memory_end, 4)?
    };
    ensure!(
        opts.stack_size.is_multiple_of(16),
        "stack size must be a multiple of 16"
    );
    let stack_top = stack_bottom
        .checked_add(opts.stack_size)
        .context("stack size overflow")?;
    let heap_base = align(stack_top.max(data_end), 4)?;
    ensure!(heap_base <= address_limit, "linear memory overflow");
    let memory_bytes = heap_base
        .checked_add(opts.initial_heap)
        .context("linear memory overflow")?;
    let pages = memory_bytes.div_ceil(opts.page_size);
    let initial = opts
        .initial_memory
        .map(|n| n / opts.page_size)
        .unwrap_or(if opts.shared { 0 } else { pages });
    ensure!(
        opts.initial_memory
            .is_none_or(|n| n.is_multiple_of(opts.page_size))
            && (opts.shared || initial >= pages),
        "initial memory must be page-aligned and cover data and stack"
    );
    ensure!(
        opts.max_memory
            .is_none_or(|n| n.is_multiple_of(opts.page_size) && n / opts.page_size >= initial),
        "maximum memory must be page-aligned and at least initial memory"
    );
    let max_pages = if memory64 {
        if opts.page_size == 1 {
            u64::MAX
        } else {
            1u64 << 48
        }
    } else {
        (1u64 << 32) / opts.page_size
    };
    ensure!(
        initial <= max_pages
            && opts
                .max_memory
                .is_none_or(|n| n / opts.page_size <= max_pages),
        "memory limit exceeds address width"
    );
    let maximum = if opts.no_growable_memory {
        Some(initial)
    } else {
        opts.max_memory
            .map(|n| n / opts.page_size)
            .or(opts.shared_memory.then_some(if memory64 {
                (1u64 << 34) / opts.page_size
            } else {
                max_pages
            }))
    };
    let weak_start = imports.len() as u32 + functions.len() as u32;
    for (i, (r, _)) in weak_functions.iter().enumerate() {
        values.insert(*r, u64::from(weak_start + i as u32));
    }
    let tls_id = weak_start + weak_functions.len() as u32;
    let ctors_id = tls_id + u32::from(opts.shared_memory);
    for r in &symbols {
        let o = &objects[r.0];
        let s = &o.symbols[r.1];
        let value = if r.0 == synthetic_object {
            Some(if let Some(section) = section_bounds.get(s.name) {
                let bounds = data
                    .iter()
                    .filter(|&&(oi, di)| objects[oi].data_names[di] == *section)
                    .map(|&(oi, di)| {
                        if let Some(pool) = strings.pool((oi, di)) {
                            let pool = &strings.pools[pool];
                            let base = pool.base.unwrap();
                            return (base, base + pool.bytes.len() as u64);
                        }
                        (
                            data_addrs[oi][di].expect("missing data address"),
                            data_addrs[oi][di].expect("missing data address")
                                + objects[oi].data[di].bytes.len() as u64,
                        )
                    });
                if s.name.starts_with("__start_") {
                    bounds.map(|(start, _)| start).min().unwrap_or(data_start)
                } else {
                    bounds.map(|(_, end)| end).max().unwrap_or(data_start)
                }
            } else {
                match s.name {
                    "__heap_base" => heap_base,
                    "__heap_end" => initial.wrapping_mul(opts.page_size) & address_limit,
                    "__data_end" => data_end,
                    "__global_base" | "__dso_handle" => data_start,
                    "__stack_low" => stack_bottom,
                    "__stack_high" => stack_top,
                    "__wasm_first_page_end" => opts.page_size,
                    _ => unreachable!(),
                }
            })
        } else if s.common() {
            Some(commons[r].0)
        } else if s.absolute() {
            Some(s.offset)
        } else if s.undefined() {
            match (s.kind, s.name) {
                (0, "__wasm_call_ctors") => Some(u64::from(ctors_id)),
                (0, "__wasm_apply_data_relocs") if opts.pic() => Some(u64::from(ctors_id + 1)),
                (0, "__wasm_init_tls") if opts.shared_memory => Some(u64::from(tls_id)),
                (1, _) if opts.pic() => None,
                (1, "__heap_base") => Some(heap_base),
                (1, "__data_end") => Some(data_end),
                (1, "__global_base" | "__dso_handle") => Some(data_start),
                (1, "__wasm_first_page_end") => Some(opts.page_size),
                (1, "__heap_end") => Some(initial.wrapping_mul(opts.page_size) & address_limit),
                (1, "__stack_low") => Some(stack_bottom),
                (1, "__stack_high") => Some(stack_top),
                _ => None,
            }
        } else {
            match s.kind {
                0 => Some(u64::from(
                    function_ids[r.0][s.index as usize - o.imports.len()]
                        .expect("missing function index"),
                )),
                1 => Some(
                    o.data_strings[s.index as usize]
                        .then(|| strings.address((r.0, s.index as usize), s.offset))
                        .flatten()
                        .unwrap_or(
                            data_addrs[r.0][s.index as usize]
                                .expect("missing data address")
                                .checked_add(s.offset)
                                .context("symbol address overflow")?,
                        ),
                ),
                _ => None,
            }
        };
        if let Some(v) = value {
            values.insert(*r, v);
        }
    }
    let global_ids = crate::values::IndexedValues::from_entries(
        objects.iter().map(|o| o.defined_globals.len()),
        live_globals.iter().enumerate().map(|(index, &r)| {
            (
                r,
                global_imports.len() as u32 + synthetic_globals.len() as u32 + index as u32,
            )
        }),
    );
    if !live_globals.is_empty() {
        for &r in &symbols {
            let s = &objects[r.0].symbols[r.1];
            if s.kind == 2 && !s.undefined() {
                values.insert(
                    r,
                    u64::from(global_ids[&(r.0, s.index as usize - objects[r.0].globals.len())]),
                );
            }
        }
    }
    let tag_ids = crate::values::IndexedValues::from_entries(
        objects.iter().map(|o| o.tags.len()),
        live_tags
            .iter()
            .enumerate()
            .map(|(i, &r)| (r, tag_imports.len() as u32 + i as u32)),
    );
    if !live_tags.is_empty() {
        for &r in &symbols {
            let s = &objects[r.0].symbols[r.1];
            if s.kind == 4 && !s.undefined() {
                values.insert(
                    r,
                    u64::from(tag_ids[&(r.0, s.index as usize - objects[r.0].tag_imports.len())]),
                );
            }
        }
    }
    let chunks = functions
        .iter()
        .map(|&(oi, ci)| (oi, &objects[oi].code[ci]))
        .chain(data.iter().map(|&(oi, di)| (oi, &objects[oi].data[di])))
        .chain(
            live_globals
                .iter()
                .map(|&(oi, gi)| (oi, &objects[oi].defined_globals[gi])),
        );
    let signature_stub_ids: HashSet<_> = signature_stubs
        .iter()
        .filter_map(|r| values.get(r).copied())
        .collect();
    let is_stub = |value: u64| {
        (u64::from(weak_start)..u64::from(tls_id)).contains(&value)
            || signature_stub_ids.contains(&value)
    };
    let mut table_functions = Vec::new();
    let mut got = dynamic_got.clone();
    let mut local_got_count = 0;
    // Both tables depend on the same live relocations. Preserve their input
    // order in one walk, without materializing a temporary list of chunks.
    for (i, chunk) in chunks.filter(|(_, chunk)| chunk.needs_table_or_got()) {
        for r in objects[i].relocs(chunk) {
            if matches!(r.kind, 1 | 2 | 12 | 18 | 19 | 24)
                || (matches!(r.kind, 7 | 13) && objects[i].symbols[r.index()].kind == 0)
            {
                let value = values[&resolve((i, r.index()))];
                if !is_stub(value) {
                    table_functions.push(value);
                }
            }
            if matches!(r.kind, 7 | 13) {
                let r = resolve((i, r.index()));
                if matches!(objects[r.0].symbols[r.1].kind, 0 | 1) {
                    let index = global_imports.len() as u32
                        + synthetic_globals.len() as u32
                        + live_globals.len() as u32
                        + local_got_count;
                    if let std::collections::btree_map::Entry::Vacant(entry) = got.entry(r) {
                        entry.insert(index);
                        local_got_count += 1;
                    }
                }
            }
        }
    }
    for &(oi, gi) in &live_globals {
        for reference in &objects[oi].global_refs[gi] {
            if reference.kind == 0 {
                let si = objects[oi].initializer_symbol(reference)?;
                table_functions.push(values[&resolve((oi, si))]);
            }
        }
    }
    table_functions.sort_unstable();
    table_functions.dedup();
    let table_size = opts
        .table_base
        .checked_add(table_functions.len().try_into()?)
        .context("function table size overflow")?;
    ensure!(
        table64 || table_size <= u64::from(u32::MAX),
        "32-bit function table size overflow"
    );
    let need_table = opts.export_table
        || !table_functions.is_empty()
        || objects
            .iter()
            .enumerate()
            .any(|(i, o)| active[i] && o.tables.iter().any(|t| t.name == crate::tables::INDIRECT));
    let import_table = opts.import_table && (!opts.pic() || need_table);
    let tables = crate::tables::Tables::layout(
        &objects,
        &symbols,
        &type_maps,
        (need_table || import_table).then_some((
            import_table,
            crate::tables::TableType {
                element: 0x70,
                wide: table64,
                minimum: table_size,
                maximum: (!import_table && !opts.growable_table).then_some(table_size),
            },
        )),
    )?;
    if tables.indirect.is_some_and(|index| index != 0) {
        for (i, o) in objects.iter().enumerate() {
            ensure!(
                !active[i]
                    || !o.tables.iter().any(|t| t.name == crate::tables::INDIRECT)
                    || o.features
                        .iter()
                        .any(|(prefix, feature)| *prefix == b'+' && feature == "reference-types"),
                "object without reference-types conflicts with imported table: {}",
                o.name
            );
        }
    }
    for (&r, &index) in &tables.values {
        values.insert(r, u64::from(index));
    }
    let table_ids = crate::values::TableIndices::new(&table_functions, opts.table_base);
    let emit_ctors = want_ctors || !constructors.is_empty();
    let mut wrappers = Vec::new();
    let mut wrapper_ids = HashMap::new();
    if !want_ctors && (!constructors.is_empty() || dtors.is_some()) {
        for &r in exports.values() {
            if objects[r.0].symbols[r.1].kind != 0 || wrapper_ids.contains_key(&r) {
                continue;
            }
            let input_ty = function_type_index(&objects, r)?;
            let ty = type_maps[r.0][input_ty as usize];
            let params = objects[r.0].type_info.function(input_ty)?.params().len() as u32;
            let mut body = vec![0];
            if emit_ctors {
                body.push(0x10);
                uint(&mut body, ctors_id);
            }
            for p in 0..params {
                body.push(0x20);
                uint(&mut body, p);
            }
            body.push(0x10);
            uint(&mut body, values[&r].try_into()?);
            if let Some(dtor) = dtors {
                body.push(0x10);
                uint(&mut body, values[&dtor].try_into()?);
            }
            body.push(0x0b);
            wrapper_ids.insert(r, ctors_id + u32::from(emit_ctors) + wrappers.len() as u32);
            wrappers.push((ty, body));
        }
    }
    let initialize_imported_bss = opts.import_memory.is_some()
        && !opts.emit_relocs
        && features.contains_key("bulk-memory")
        && (!commons.is_empty()
            || data.iter().any(|&(oi, di)| {
                let d = &objects[oi].data[di];
                (d.tls || objects[oi].data_names[di].starts_with(".bss"))
                    && d.bytes.iter().all(|&b| b == 0)
            }));
    let emit_memory_init = opts.shared_memory || initialize_imported_bss;
    let init_memory_id = ctors_id + u32::from(emit_ctors) + wrappers.len() as u32;
    let data_relocs_id = init_memory_id + u32::from(emit_memory_init);
    let global_relocs_id = data_relocs_id + 1;
    let emit_global_relocs = opts.pic() && local_got_count != 0;
    let function_count = u32::from(emit_global_relocs)
        + u32::from(opts.pic())
        + functions.len() as u32
        + u32::from(opts.shared_memory)
        + u32::from(emit_memory_init)
        + weak_functions.len() as u32
        + u32::from(emit_ctors)
        + wrappers.len() as u32;
    timer.phase("wasm-layout");
    let mut code_offsets = crate::compress::Locations::new(objects.iter().map(|object| object.code.len()));
    let mut code_offset = crate::binary::uint_len(function_count) as u32;
    for group in functions.chunk_by(|a, b| a.0 == b.0) {
        let oi = group[0].0;
        let object = &objects[oi];
        // Ordinary relocation-only bodies keep their input length. Establish
        // that once per object, then fill the compact starts without creating
        // per-function rewrite results or rechecking the layout representation.
        if object.code_data_refs.iter().all(Vec::is_empty)
            && object.code_element_refs.iter().all(Vec::is_empty)
            && let Some(starts) = code_offsets.unchanged_row(oi)
        {
            for &(_, ci) in group {
                let body_len: u32 = object.code[ci].bytes.len().try_into()?;
                code_offset += crate::binary::uint_len(body_len) as u32;
                starts[ci] = code_offset;
                code_offset = code_offset.checked_add(body_len).context("code section overflow")?;
            }
            continue;
        }
        for &(oi, ci) in group {
            let (body, mut location) = crate::segments::rewrite_code(
                &objects[oi],
                ci,
                objects[oi].code[ci].bytes,
                |di| passive_ids[&(oi, di)],
                |ei| element_ids[&(oi, ei)],
                false,
            )?;
            ensure!(
                body.len() == objects[oi].code[ci].bytes.len() || !retained_dwarf[oi],
                "{}: function {}: segment index growth ({} -> {} bytes) with retained DWARF is unsupported; use --strip-debug",
                objects[oi].name,
                objects[oi].imports.len() + ci,
                objects[oi].code[ci].bytes.len(),
                body.len(),
            );
            let body_len: u32 = body.len().try_into()?;
            code_offset += crate::binary::uint_len(body_len) as u32;
            location.start = code_offset;
            code_offsets.insert((oi, ci), location);
            code_offset = code_offset
                .checked_add(body_len)
                .context("code section overflow")?;
        }
    }
    let custom_strings = crate::strings::Strings::custom(opts, &objects, &active)?;
    let mut custom_offsets = HashMap::new();
    let mut custom_sizes = BTreeMap::<String, u32>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for custom in &object.custom {
            if !opts.keep_custom(&custom.name) {
                continue;
            }
            if let Some(offset) = custom_strings.address((oi, custom.section), 0) {
                custom_offsets.insert((oi, custom.section), u32::try_from(offset)?);
                continue;
            }
            let size = custom_sizes.entry(custom.name.clone()).or_default();
            custom_offsets.insert((oi, custom.section), *size);
            *size = size
                .checked_add(custom.chunk.bytes.len().try_into()?)
                .context("custom section overflow")?;
        }
    }
    let resolution_cache = resolution_cache.freeze();
    let resolve = |r| resolution_cache.resolve(r, || crate::link::resolve(&objects, &defs, r));
    let patch_in_place = |oi: usize,
                          c: &Chunk,
                          data_index: Option<usize>,
                          debug: bool,
                          code_offsets: &crate::compress::Locations,
                          bytes: &mut [u8]|
     -> Result<()> {
        for r in objects[oi].relocs(c) {
            if opts.pic() && !debug && matches!(r.kind, 2 | 5 | 16 | 19) {
                ensure!(
                    data_index.is_some(),
                    "absolute dynamic relocation outside data; compile with -fPIC"
                );
                bytes[r.offset..r.offset + r.width()].fill(0);
                continue;
            }
            let target = if r.kind == 6 {
                None
            } else {
                Some(resolve((oi, r.index())))
            };
            let mut value = if r.kind == 6 {
                u64::from(type_maps[oi][r.index()])
            } else if matches!(r.kind, 8 | 22) {
                let target = target.expect("function-offset relocation target");
                let obj = &objects[target.0];
                let sym = &obj.symbols[target.1];
                sym.index
                    .checked_sub(obj.imports.len() as u32)
                    .and_then(|ci| code_offsets.get((target.0, ci as usize)))
                    .map(|location| location.address(r.addend))
                    .transpose()?
                    .unwrap_or(0)
            } else if r.kind == 9 {
                u64::from(
                    *custom_offsets
                        .get(&(oi, objects[oi].symbols[r.index()].index as usize))
                        .context("relocation to missing custom section")?,
                )
            } else if debug {
                values
                    .get(&target.expect("symbol relocation target"))
                    .copied()
                    .unwrap_or(0)
            } else {
                *values
                    .get(&target.expect("symbol relocation target"))
                    .context("missing relocation value")?
            };
            ensure!(
                debug
                    || !target.is_some_and(|r| dynamic_got.contains_key(&r))
                    || matches!(r.kind, 0 | 7 | 13 | 20),
                "dynamic data import requires a GOT relocation; compile input with -fPIC"
            );
            if matches!(r.kind, 7 | 13) && target.is_some_and(|r| got.contains_key(&r)) {
                value = u64::from(got[&target.unwrap()]);
            }
            if matches!(r.kind, 1 | 2 | 12 | 18 | 19 | 24) {
                value = if is_stub(value) {
                    0
                } else {
                    table_ids[&value]
                        - if matches!(r.kind, 12 | 24) {
                            opts.table_base
                        } else {
                            0
                        }
                };
            }
            if matches!(r.kind, 3..=5 | 9 | 11 | 14..=17 | 21 | 23 | 25)
                && !target.is_some_and(|target| {
                    let symbol = &objects[target.0].symbols[target.1];
                    symbol.kind == 1 && symbol.undefined()
                })
            {
                let merged = if r.kind == 9 {
                    u64::try_from(r.addend).ok().and_then(|offset| {
                        custom_strings
                            .address((oi, objects[oi].symbols[r.index()].index as usize), offset)
                    })
                } else {
                    target.and_then(|target| {
                        let symbol = &objects[target.0].symbols[target.1];
                        if symbol.kind != 1
                            || symbol.undefined()
                            || symbol.common()
                            || symbol.absolute()
                            || !objects[target.0].data_strings[symbol.index as usize]
                        {
                            return None;
                        }
                        let offset =
                            u64::try_from(i128::from(symbol.offset) + i128::from(r.addend)).ok()?;
                        strings.address((target.0, symbol.index as usize), offset)
                    })
                };
                let n = merged.map_or(i128::from(value) + i128::from(r.addend), i128::from);
                ensure!(
                    (0..=i128::from(address_limit)).contains(&n),
                    "memory relocation overflow"
                );
                value = n as u64;
            }
            if matches!(r.kind, 21 | 25)
                && !target.is_some_and(|r| objects[r.0].symbols[r.1].undefined())
            {
                value = value.wrapping_sub(tls_base);
            }
            if r.kind == 23 && !target.is_some_and(|r| objects[r.0].symbols[r.1].undefined()) {
                let di = data_index.context("local-relative memory relocation outside data")?;
                value = value.wrapping_sub(
                    data_addrs[oi][di].expect("missing data address") + r.offset as u64,
                );
            }
            if r.kind == 23 {
                value &= u64::from(u32::MAX);
            }
            r.write_value(&mut bytes[r.offset..r.offset + r.width()], value)?;
        }
        Ok(())
    };
    let patch = |oi: usize,
                 c: &Chunk,
                 data_index: Option<usize>,
                 debug: bool,
                 code_offsets: &crate::compress::Locations|
     -> Result<Vec<u8>> {
        let mut bytes = c.bytes.to_vec();
        patch_in_place(oi, c, data_index, debug, code_offsets, &mut bytes)?;
        Ok(bytes)
    };
    let mut compressed_bodies = Vec::new();
    if opts.compress_relocations {
        let mut offset = Vec::new();
        uint(&mut offset, function_count);
        let mut position = offset.len() as u32;
        let mut locations = crate::compress::Locations::new(objects.iter().map(|object| object.code.len()));
        for &(oi, ci) in &functions {
            let chunk = &objects[oi].code[ci];
            ensure!(
                !objects[oi]
                    .relocs(chunk)
                    .iter()
                    .any(|r| matches!(r.kind, 8 | 22)),
                "function-offset relocation in compressed code is unsupported"
            );
            let patched = patch(oi, chunk, None, false, &code_offsets)?;
            let (bytes, mut location) = crate::segments::rewrite_code(
                &objects[oi],
                ci,
                &patched,
                |di| passive_ids[&(oi, di)],
                |ei| element_ids[&(oi, ei)],
                true,
            )?;
            offset.clear();
            uint(&mut offset, bytes.len().try_into()?);
            position = position
                .checked_add(offset.len().try_into()?)
                .context("code section overflow")?;
            location.start = position;
            locations.insert((oi, ci), location);
            position = position
                .checked_add(bytes.len().try_into()?)
                .context("code section overflow")?;
            compressed_bodies.push(bytes.into_owned());
        }
        code_offsets = locations;
    }
    timer.phase("wasm-compress");
    let mut output = b"\0asm\x01\0\0\0".to_vec();
    let mut p = vec![];
    if opts.pic() {
        let alignment = data
            .iter()
            .map(|&(oi, di)| objects[oi].data[di].alignment())
            .chain(
                objects
                    .iter()
                    .enumerate()
                    .filter(|(i, _)| active[*i])
                    .flat_map(|(_, object)| object.symbols.iter())
                    .filter_map(|s| s.common().then_some(s.alignment)),
            )
            .max()
            .unwrap_or(0);
        let mut info = vec![];
        uint(
            &mut info,
            data_end
                .try_into()
                .context("dynamic memory exceeds dylink.0 size limit")?,
        );
        uint(&mut info, alignment);
        uint(&mut info, table_size.try_into()?);
        uint(&mut info, 0);
        name(&mut p, "dylink.0");
        p.push(1);
        blob(&mut p, &info);
        if !libraries.is_empty() {
            info.clear();
            uint(&mut info, libraries.len() as u32);
            for library in &libraries {
                name(&mut info, &library.name);
            }
            p.push(2);
            blob(&mut p, &info);
        }
        if !opts.runtime_paths.is_empty() {
            info.clear();
            uint(&mut info, opts.runtime_paths.len().try_into()?);
            for path in &opts.runtime_paths {
                name(&mut info, path);
            }
            p.push(5);
            blob(&mut p, &info);
        }
        let tls_exports: Vec<_> = exports
            .iter()
            .filter(|(_, r)| objects[r.0].symbols[r.1].flags & 0x100 != 0)
            .collect();
        if !tls_exports.is_empty() {
            info.clear();
            uint(&mut info, tls_exports.len() as u32);
            for (field, r) in tls_exports {
                name(&mut info, field);
                uint(&mut info, objects[r.0].symbols[r.1].flags & (0x100 | 3 | 4));
            }
            p.push(3);
            blob(&mut p, &info);
        }
        let mut weak = BTreeSet::new();
        for r in &symbols {
            let sym = &objects[r.0].symbols[r.1];
            if !sym.weak() || !sym.undefined() {
                continue;
            }
            if sym.kind == 0 {
                let import = &objects[r.0].imports[sym.index as usize];
                weak.insert((import.module, import.name));
            }
            if sym.kind == 1 {
                // The loader resolves GOT entries by symbol name in env.
                weak.insert(("env", sym.name));
            }
        }
        if !weak.is_empty() {
            info.clear();
            uint(&mut info, weak.len() as u32);
            for (module, field) in weak {
                name(&mut info, module);
                name(&mut info, field);
                uint(&mut info, 0x11);
            }
            p.push(4);
            blob(&mut p, &info);
        }
        section(&mut output, 0, &p);
        p.clear();
    }
    uint(&mut p, types.values.len() as u32);
    for ty in types.values {
        p.extend(ty);
    }
    section(&mut output, 1, &p);
    if !imports.is_empty()
        || !global_imports.is_empty()
        || !tag_imports.is_empty()
        || !tables.imports.is_empty()
        || opts.import_memory.is_some()
    {
        p.clear();
        uint(
            &mut p,
            imports.len() as u32
                + global_imports.len() as u32
                + tag_imports.len() as u32
                + u32::from(opts.import_memory.is_some())
                + tables.imports.len() as u32,
        );
        for (i, ty) in &imports {
            name(&mut p, &i.module);
            name(&mut p, &i.name);
            p.push(0);
            uint(&mut p, *ty);
        }
        for (import, ty) in &tag_imports {
            name(&mut p, &import.module);
            name(&mut p, &import.name);
            p.extend([4, 0]);
            uint(&mut p, *ty);
        }
        for import in &global_imports {
            name(&mut p, &import.module);
            name(&mut p, &import.name);
            p.push(3);
            crate::types::write_global(&mut p, import.ty);
        }
        for (import, ty) in &tables.imports {
            name(&mut p, &import.module);
            name(&mut p, &import.name);
            p.push(1);
            ty.write(&mut p);
        }
        if let Some((module, field)) = &opts.import_memory {
            name(&mut p, module);
            name(&mut p, field);
            p.push(2);
            uint(
                &mut p,
                u32::from(maximum.is_some())
                    | (u32::from(opts.shared_memory) << 1)
                    | (u32::from(memory64) << 2)
                    | (u32::from(opts.page_size != 65536) << 3),
            );
            uint64(&mut p, initial);
            if let Some(max) = maximum {
                uint64(&mut p, max);
            }
            if opts.page_size != 65536 {
                uint(&mut p, 0);
            }
        }
        section(&mut output, 2, &p);
    }
    // Always offer the constructor dispatcher. Like wasm-ld it is called by
    // startup code, not installed as a start section that could run it twice.
    p.clear();
    uint(&mut p, function_count);
    for &(i, ci) in &functions {
        uint(&mut p, type_maps[i][objects[i].functions[ci] as usize]);
    }
    for &(_, ty) in &weak_functions {
        uint(&mut p, ty);
    }
    if opts.shared_memory {
        uint(&mut p, tls_type);
    }
    if emit_ctors {
        uint(&mut p, void_type);
    }
    for (ty, _) in &wrappers {
        uint(&mut p, *ty);
    }
    for _ in 0..(u32::from(emit_memory_init) + u32::from(opts.pic())) {
        uint(&mut p, void_type);
    }
    if emit_global_relocs {
        uint(&mut p, void_type);
    }
    section(&mut output, 3, &p);
    if !tables.definitions.is_empty() {
        p.clear();
        uint(&mut p, tables.definitions.len() as u32);
        for ty in &tables.definitions {
            ty.write(&mut p);
        }
        section(&mut output, 4, &p);
    }
    p.clear();
    uint(&mut p, 1);
    uint(
        &mut p,
        u32::from(maximum.is_some())
            | (u32::from(opts.shared_memory) << 1)
            | (u32::from(memory64) << 2)
            | (u32::from(opts.page_size != 65536) << 3),
    );
    uint64(&mut p, initial);
    if let Some(max) = maximum {
        uint64(&mut p, max);
    }
    if opts.page_size != 65536 {
        uint(&mut p, 0);
    }
    if opts.import_memory.is_none() {
        section(&mut output, 5, &p);
    }
    if !live_tags.is_empty() {
        p.clear();
        uint(&mut p, live_tags.len() as u32);
        for &(oi, ti) in &live_tags {
            p.push(0);
            uint(&mut p, type_maps[oi][objects[oi].tags[ti] as usize]);
        }
        section(&mut output, 13, &p);
    }
    let mut export_rows = Vec::new();
    if let Some(name) = &opts.export_memory {
        export_rows.push((name.clone(), 2, 0));
    }
    if opts.export_table {
        export_rows.push((
            "__indirect_function_table".into(),
            1,
            tables.indirect.unwrap(),
        ));
    }
    let mut globals = Vec::<(u32, Vec<u8>)>::new();
    for (name, mutable) in synthetic_globals {
        let (mutable, value) = match name.as_str() {
            "__stack_pointer" => (true, stack_top),
            "__memory_base" => (mutable, 0),
            "__table_base" => (mutable, opts.table_base),
            "__tls_base" => (mutable, if opts.shared_memory { 0 } else { tls_base }),
            "__tls_size" => (false, tls_size),
            "__tls_align" => (
                false,
                if tls_size == 0 {
                    0
                } else {
                    1u64 << tls_alignment
                },
            ),
            _ => unreachable!(),
        };
        let mut init = Vec::new();
        pointer(&mut init, value, memory64);
        globals.push((u32::from(pointer_type) | (u32::from(mutable) << 8), init));
    }
    for &(oi, gi) in &live_globals {
        let chunk = &objects[oi].defined_globals[gi];
        let patched = patch(oi, chunk, None, false, &code_offsets)?;
        let mut init = Vec::new();
        let mut last = 0;
        let relocated: HashSet<_> = objects[oi]
            .relocs(chunk)
            .iter()
            .map(|rel| rel.offset)
            .collect();
        for reference in &objects[oi].global_refs[gi] {
            if relocated.contains(&reference.start) {
                continue;
            }
            init.extend_from_slice(&patched[last..reference.start]);
            if reference.kind == 6 {
                crate::binary::sint64(
                    &mut init,
                    i64::from(
                        *type_maps[oi]
                            .get(reference.index as usize)
                            .context("invalid initializer type index")?,
                    ),
                );
            } else {
                let si = objects[oi].initializer_symbol(reference)?;
                uint(&mut init, values[&resolve((oi, si))].try_into()?);
            }
            last = reference.end;
        }
        init.extend_from_slice(&patched[last..]);
        globals.push((
            crate::types::remap_value(objects[oi].global_types[gi], &type_maps[oi])?,
            init,
        ));
    }
    let mut got_rows: Vec<_> = got
        .iter()
        .filter(|(r, _)| !dynamic_got.contains_key(r))
        .collect();
    got_rows.sort_unstable_by_key(|(_, index)| **index);
    for (&r, _) in got_rows {
        let mut value = values[&r];
        if objects[r.0].symbols[r.1].kind == 0 {
            value = if is_stub(value) { 0 } else { table_ids[&value] };
        }
        let mut init = Vec::new();
        pointer(&mut init, value, memory64);
        globals.push((
            u32::from(pointer_type)
                | (u32::from(
                    opts.pic()
                        || (opts.shared_memory && objects[r.0].symbols[r.1].flags & 0x100 != 0),
                ) << 8),
            init,
        ));
    }
    for (name, r) in exports {
        let s = &objects[r.0].symbols[r.1];
        let value = *values.get(&r).context("missing export value")?;
        match s.kind {
            0 => export_rows.push((
                name,
                0,
                wrapper_ids.get(&r).copied().unwrap_or(value.try_into()?),
            )),
            1 => {
                let id = global_imports.len() as u32 + globals.len() as u32;
                let mut init = Vec::new();
                let value = if opts.pic() && s.flags & 0x100 != 0 {
                    value - tls_base
                } else {
                    value
                };
                pointer(&mut init, value, memory64);
                globals.push((u32::from(pointer_type), init));
                export_rows.push((name, 3, id));
            }
            2 => export_rows.push((name, 3, value.try_into()?)),
            4 => export_rows.push((name, 4, value.try_into()?)),
            5 => export_rows.push((name, 1, value.try_into()?)),
            _ => bail!("unsupported export {name}"),
        }
    }
    if opts.pic() {
        export_rows.push(("__wasm_apply_data_relocs".into(), 0, data_relocs_id));
    }
    if want_ctors && !export_rows.iter().any(|(n, _, _)| n == "__wasm_call_ctors") {
        export_rows.push(("__wasm_call_ctors".into(), 0, ctors_id));
    }
    for name in runtime_exports {
        let (kind, index) = if name == "__wasm_init_tls" {
            (0, tls_id)
        } else {
            (3, global_imports.len() as u32 + synthetic_global_ids[&name])
        };
        export_rows.push((name, kind, index));
    }
    let output_global_count = global_imports.len() + globals.len();
    if !globals.is_empty() {
        p.clear();
        uint(&mut p, globals.len() as u32);
        for (ty, init) in globals {
            crate::types::write_global(&mut p, ty);
            p.extend(init);
        }
        section(&mut output, 6, &p);
    }
    p.clear();
    uint(&mut p, export_rows.len() as u32);
    for (n, k, i) in export_rows {
        name(&mut p, &n);
        p.push(k);
        uint(&mut p, i);
    }
    section(&mut output, 7, &p);
    if emit_memory_init {
        p.clear();
        uint(&mut p, init_memory_id);
        section(&mut output, 8, &p);
    } else if emit_global_relocs {
        p.clear();
        uint(&mut p, global_relocs_id);
        section(&mut output, 8, &p);
    }
    let declare_functions = objects
        .iter()
        .enumerate()
        .any(|(i, o)| active[i] && o.modern_types());
    if !table_functions.is_empty() || declare_functions || !passive_elements.is_empty() {
        p.clear();
        uint(
            &mut p,
            passive_elements.len() as u32
                + u32::from(!table_functions.is_empty())
                + u32::from(declare_functions),
        );
        for &(oi, _, element) in &passive_elements {
            element.write(&mut p, &type_maps[oi], |si| {
                Ok(values
                    .get(&resolve((oi, si as usize)))
                    .context("passive element references a discarded symbol")?
                    .to_owned()
                    .try_into()?)
            })?;
        }
        if !table_functions.is_empty() {
            let index = tables.indirect.unwrap();
            uint(&mut p, if index == 0 { 0 } else { 2 });
            if index != 0 {
                uint(&mut p, index);
            }
            if opts.pic() {
                p.push(0x23);
                uint(&mut p, if memory64 && !table64 { 3 } else { 1 });
                p.push(0x0b);
            } else {
                pointer(&mut p, opts.table_base, table64);
            }
            if index != 0 {
                p.push(0);
            }
            uint(&mut p, table_functions.len() as u32);
            for f in table_functions {
                uint(&mut p, f.try_into()?);
            }
        }
        if declare_functions {
            uint(&mut p, 3); // declarative function segment, no runtime table
            p.push(0);
            uint(&mut p, imports.len() as u32 + function_count);
            for i in 0..imports.len() as u32 + function_count {
                uint(&mut p, i);
            }
        }
        section(&mut output, 9, &p);
    }
    let target_address = |r: Ref, addend: i64| {
        let symbol = &objects[r.0].symbols[r.1];
        let (global, value) = if let Some(&global) = dynamic_got.get(&r) {
            (Some(global), 0)
        } else if symbol.kind == 0 {
            (
                Some(1),
                if is_stub(values[&r]) {
                    0
                } else {
                    table_ids[&values[&r]]
                },
            )
        } else {
            (
                (!symbol.absolute() || r.0 == synthetic_object).then_some(0),
                values[&r],
            )
        };
        crate::shared::Address {
            global,
            offset: if symbol.kind == 1
                && !symbol.undefined()
                && !symbol.common()
                && !symbol.absolute()
            {
                u64::try_from(i128::from(symbol.offset) + i128::from(addend))
                    .ok()
                    .and_then(|offset| strings.address((r.0, symbol.index as usize), offset))
                    .unwrap_or_else(|| value.wrapping_add(addend as u64))
                    & address_limit
            } else {
                value.wrapping_add(addend as u64) & address_limit
            },
        }
    };
    // Ordinary data acquired addresses monotonically in layout order. Pooled
    // strings and common symbols are appended separately and still need sorting.
    let mut pending_segments = crate::segments::Pending::new(
        strings.pools.is_empty() && commons.is_empty(),
    );
    for &(oi, di) in &data {
        if objects[oi].data_strings[di] && strings.pool((oi, di)).is_some() {
            continue;
        }
        let d = &objects[oi].data[di];
        let name =
            crate::segments::name(objects[oi].data_names[di], d.tls, opts.merge_data_segments);
        pending_segments.push((
            name,
            data_addrs[oi][di].expect("missing data address"),
            if d.relocs.is_empty() {
                std::borrow::Cow::Borrowed(d.bytes)
            } else {
                std::borrow::Cow::Owned(patch(oi, d, Some(di), false, &code_offsets)?)
            },
            d.tls,
            (name.starts_with(".bss") || d.tls)
                && !opts.emit_relocs
                && (emit_memory_init || (!opts.pic() && opts.import_memory.is_none())),
        ));
    }
    for &(address, size) in commons.values() {
        pending_segments.push((
            ".bss",
            address,
            std::borrow::Cow::Owned(vec![0; usize::try_from(size)?]),
            false,
            !opts.emit_relocs
                && (emit_memory_init || (!opts.pic() && opts.import_memory.is_none())),
        ));
    }
    for pool in &strings.pools {
        pending_segments.push((
            pool.name.as_str(),
            pool.base.unwrap(),
            std::borrow::Cow::Borrowed(pool.bytes.as_slice()),
            false,
            false,
        ));
    }
    let mut output_segments = pending_segments.finish()?;
    let mut data_count = passive_data.len() as u32;
    for segment in &mut output_segments {
        if segment.runtime.index.is_some() {
            segment.runtime.index = Some(data_count);
            data_count += 1;
        }
    }
    let segments: Vec<_> = output_segments.iter().map(|s| s.runtime.clone()).collect();
    let tls_got: Vec<_> = got
        .iter()
        .filter(|(r, _)| {
            opts.shared_memory
                && !dynamic_got.contains_key(r)
                && !objects[r.0].symbols[r.1].undefined()
                && objects[r.0].symbols[r.1].flags & 0x100 != 0
        })
        .map(|(&r, &index)| (index, values[&r] - tls_base))
        .collect();
    let mut tls_stores = Vec::new();
    if opts.pic() {
        for &(oi, di) in &data {
            if !objects[oi].data[di].tls {
                continue;
            }
            for rel in objects[oi].relocs(&objects[oi].data[di]) {
                if matches!(rel.kind, 2 | 5 | 16 | 19) {
                    tls_stores.push((
                        data_addrs[oi][di].expect("missing data address") - tls_base
                            + rel.offset as u64,
                        target_address(resolve((oi, rel.index())), rel.addend),
                    ));
                }
            }
        }
    }
    let tls = crate::runtime::Tls {
        base: tls_base,
        size: tls_size,
        global: global_imports.len() as u32
            + synthetic_global_ids.get("__tls_base").copied().unwrap_or(0),
        got: &tls_got,
        stores: &tls_stores,
    };
    let output_data_count = if opts.pic() && !opts.shared_memory {
        passive_data.len() as u32 + u32::from(data_end != 0)
    } else {
        data_count
    };
    if opts.shared_memory || !passive_data.is_empty() {
        p.clear();
        uint(&mut p, output_data_count);
        section(&mut output, 12, &p);
    }
    // Size the small synthesized suffix before reserving the native body
    // span. Defer any suffix error until native emission has completed so its
    // original first-error precedence is retained.
    let code_tail = (|| -> Result<Vec<u8>> {
        let mut tail = Vec::new();
        for _ in &weak_functions {
            blob(&mut tail, TRAP_BODY);
        }
        if opts.shared_memory {
            blob(&mut tail, &crate::runtime::init_tls(&segments, &tls, memory64));
        }
        if emit_ctors {
            let mut body = vec![0];
            constructors.sort_by_key(|(priority, _)| *priority);
            for (_, r) in constructors {
                body.push(0x10);
                uint(&mut body, values[&r].try_into()?);
            }
            body.push(0x0b);
            blob(&mut tail, &body);
        }
        for (_, body) in wrappers {
            blob(&mut tail, &body);
        }
        if opts.shared_memory {
            blob(
                &mut tail,
                &crate::runtime::init_memory(
                    &segments,
                    init_flag,
                    &tls,
                    memory64,
                    opts.pic().then_some(0),
                    emit_global_relocs.then_some(global_relocs_id),
                ),
            );
        }
        if initialize_imported_bss && !opts.shared_memory {
            blob(
                &mut tail,
                &crate::runtime::init_bss(
                    &segments,
                    memory64,
                    opts.pic().then_some(0),
                    emit_global_relocs.then_some(global_relocs_id),
                ),
            );
        }
        if opts.pic() {
            let initializers: Vec<_> = got
                .iter()
                .filter(|(r, _)| {
                    !dynamic_got.contains_key(r) && objects[r.0].symbols[r.1].flags & 0x100 == 0
                })
                .map(|(&r, &index)| (index, target_address(r, 0)))
                .collect();
            let mut stores = vec![];
            for &(oi, di) in &data {
                for rel in objects[oi].relocs(&objects[oi].data[di]) {
                    if matches!(rel.kind, 2 | 5 | 16 | 19) {
                        ensure!(
                            rel.width() == if memory64 { 8 } else { 4 },
                            "dynamic data relocation width does not match memory width"
                        );
                        stores.push((
                            data_addrs[oi][di].expect("missing data address") + rel.offset as u64,
                            target_address(resolve((oi, rel.index())), rel.addend),
                        ));
                    }
                }
            }
            blob(
                &mut tail,
                &crate::shared::apply_relocations(&[], &stores, memory64),
            );
            if emit_global_relocs {
                blob(
                    &mut tail,
                    &crate::shared::apply_relocations(&initializers, &[], memory64),
                );
            }
        }
        Ok(tail)
    })();
    let direct_size = (!opts.compress_relocations && code_offset >= 128 * 1024)
        .then(|| code_tail.as_ref().ok())
        .flatten()
        .and_then(|tail| (code_offset as usize).checked_add(tail.len()))
        .and_then(|size| u32::try_from(size).ok());
    p.clear();
    let (code_out, code_base) = if let Some(size) = direct_size {
        // Data and names normally trigger Vec's next geometric growth after
        // CODE. Reserve that same capacity before filling the code bytes, so
        // the later append need not copy the complete native section again.
        if (output_data_count != 0 || opts.keep_metadata("name"))
            && (!opts.pic() || opts.shared_memory)
        {
            let reserve = (|| {
                let end = output.len().checked_add(1)?
                    .checked_add(crate::binary::uint_len(size))?
                    .checked_add(size as usize)?;
                if end <= output.capacity() { return None; }
                let data_bytes = passive_data.iter()
                    .map(|&(oi, di)| objects[oi].data[di].bytes.len())
                    .chain(output_segments.iter().filter(|s| s.runtime.index.is_some()).map(|s| s.bytes.len()))
                    .try_fold(0usize, |total, bytes| total.checked_add(bytes))?;
                let data_bound = data_bytes.checked_add((output_data_count as usize).checked_mul(24)?)?.checked_add(16)?;
                if data_bound > end { return None; }
                end.checked_mul(2)?.checked_sub(output.len())
            })();
            // This is only a capacity hint. Allocation failure retains the
            // established allocation and diagnostic path below.
            if let Some(additional) = reserve { let _ = output.try_reserve(additional); }
        }
        output.push(10);
        uint(&mut output, size);
        let base = output.len();
        (&mut output, base)
    } else {
        (&mut p, 0)
    };
    uint(code_out, function_count);
    if opts.compress_relocations {
        for bytes in &compressed_bodies {
            blob(code_out, bytes);
        }
    } else {
        crate::emit::code_bodies(
            code_out,
            &functions,
            code_base + code_offset as usize,
            |(oi, ci)| {
                let location = code_offsets.get((oi, ci))
                    .context("missing code layout")?;
                Ok(code_base + location.start as usize
                    ..code_base + usize::try_from(location.address(objects[oi].code[ci].bytes.len() as i64)?)?)
            },
            |(oi, ci), output| {
                let object = &objects[oi];
                let chunk = &object.code[ci];
                if object.code_data_refs.get(ci).is_none_or(Vec::is_empty)
                    && object.code_element_refs.get(ci).is_none_or(Vec::is_empty)
                {
                    ensure!(
                        output.len() == chunk.bytes.len(),
                        "code size changed after layout"
                    );
                    output.copy_from_slice(chunk.bytes);
                    patch_in_place(oi, chunk, None, false, &code_offsets, output)
                } else {
                    // Index growth needs the established rewrite/coordinate
                    // logic; ordinary LLVM bodies are patched directly above.
                    let bytes = patch(oi, chunk, None, false, &code_offsets)?;
                    let (bytes, _) = crate::segments::rewrite_code(
                        object,
                        ci,
                        &bytes,
                        |di| passive_ids[&(oi, di)],
                        |ei| element_ids[&(oi, ei)],
                        false,
                    )?;
                    ensure!(
                        output.len() == bytes.len(),
                        "rewritten code size changed after layout"
                    );
                    output.copy_from_slice(&bytes);
                    Ok(())
                }
            },
            archive_pool.as_deref(),
        )?;
    }
    code_out.extend(code_tail?);
    if direct_size.is_none() {
        section(&mut output, 10, &p);
    }
    let mut staged = None;
    if !opts.pic() || opts.shared_memory {
        let segments = passive_data
            .iter()
            .map(|&(oi, di)| (None, objects[oi].data[di].bytes))
            .chain(output_segments.iter().filter_map(|segment| {
                segment.runtime.index.map(|_| {
                    (
                        (!opts.shared_memory).then_some(segment.runtime.address),
                        segment.bytes.as_ref(),
                    )
                })
            }));
        // Large literal-data links otherwise allocate/copy the payload twice.
        // Keep code-heavy links on their existing validation/name pipeline;
        // consumers needing a contiguous mutable module keep that path too.
        let stream = code_offset < 256 * 1024
            && !opts.emit_relocs
            && !opts.print_map
            && opts.map.is_none()
            && opts.build_id.is_none()
            && segments.clone().map(|(_, bytes)| bytes.len()).sum::<usize>() >= 1024 * 1024;
        if stream {
            staged = Some(crate::output::Staged::new(&opts.output, &output, segments, memory64)?);
            output.clear();
        } else {
            crate::segments::emit_data(&mut output, segments, memory64)?;
        }
    } else if output_data_count != 0 {
        p.clear();
        uint(&mut p, output_data_count);
        for &(oi, di) in &passive_data {
            p.push(1);
            blob(&mut p, objects[oi].data[di].bytes);
        }
        if data_end != 0 {
            let stored_end = output_segments
                .iter()
                .filter(|s| s.runtime.index.is_some())
                .map(|s| s.runtime.address + s.bytes.len() as u64)
                .max()
                .unwrap_or(0);
            let mut merged = vec![0; usize::try_from(stored_end)?];
            for segment in output_segments.iter().filter(|s| s.runtime.index.is_some()) {
                let start = segment.runtime.address as usize;
                merged[start..start + segment.bytes.len()].copy_from_slice(&segment.bytes);
            }
            p.extend([0, 0x23, 0, 0x0b]);
            blob(&mut p, &merged);
        }
        section(&mut output, 11, &p);
    }
    let mut custom_output = BTreeMap::<String, std::borrow::Cow<'_, [u8]>>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for custom in &object.custom {
            if custom_offsets.contains_key(&(oi, custom.section))
                && custom_strings.pool((oi, custom.section)).is_none()
            {
                let bytes = patch(oi, &custom.chunk, None, true, &code_offsets)?;
                match custom_output.entry(custom.name.clone()) {
                    std::collections::btree_map::Entry::Vacant(entry) => {
                        entry.insert(std::borrow::Cow::Owned(bytes));
                    }
                    std::collections::btree_map::Entry::Occupied(mut entry) => {
                        entry.get_mut().to_mut().extend(bytes);
                    }
                }
            }
        }
    }
    for pool in &custom_strings.pools {
        custom_output.insert(pool.name.clone(), std::borrow::Cow::Borrowed(&pool.bytes));
    }
    for (section_name, bytes) in custom_output {
        p.clear();
        name(&mut p, &section_name);
        p.extend_from_slice(&bytes);
        section(&mut output, 0, &p);
    }
    if opts.emit_relocs {
        crate::emit::Final {
            opts,
            objects: &objects,
            active: &active,
            resolve: &resolve,
            symbols: &symbols,
            values: &values,
            functions: &functions,
            data: &data,
            passive_data: &passive_data,
            data_addrs: &data_addrs,
            code_offsets: &code_offsets,
            type_maps: &type_maps,
            custom_offsets: &custom_offsets,
            custom_strings: &custom_strings,
            strings: &strings,
            segments: &output_segments,
            imported: [
                imports.len(),
                0,
                global_imports.len(),
                0,
                tag_imports.len(),
                tables.imports.len(),
            ],
        }
        .append(&mut output)?;
    }
    timer.phase("wasm-emit");
    let mut validation = None;
    let mut prepared = None;
    if opts.keep_metadata("name") {
        let collect_names = || {
            let mut literal = HashSet::new();
            let mut names = vec![None; imports.len() + function_count as usize];
            for (i, (import, _)) in imports.iter().enumerate() {
                names[i] = Some(std::borrow::Cow::Borrowed(import.name));
            }
            if let Some(pool) = archive_pool.as_deref().filter(|pool| {
                functions.len() >= 4096 && pool.current_num_threads() > 1
                    && functions.first().zip(functions.last()).is_some_and(|(a, b)| a.0 != b.0)
            }) {
                literal.extend(crate::function_names::collect(
                    &mut names, imports.len(), &objects, &function_ids,
                    &functions, opts.demangle, pool,
                ).into_iter().map(|index| (1, index)));
            } else {
                // Visit each symbol once. The first alias supplies the fallback name;
                // explicit debug names below still override it.
                for (oi, object) in objects.iter().enumerate() {
                    for symbol in object.symbols.iter().filter(|symbol| symbol.kind == 0) {
                        if let Some(index) = (symbol.index as usize)
                            .checked_sub(object.imports.len())
                            .and_then(|ci| function_ids[oi].get(ci))
                            .copied()
                            .flatten()
                        {
                            names[index as usize].get_or_insert_with(|| symbol.name.into());
                        }
                    }
                }
                for &(oi, ci) in &functions {
                    let index = function_ids[oi][ci].expect("missing function index");
                    if let Some(debug) = objects[oi]
                        .debug_names
                        .get(&(1, (ci + objects[oi].imports.len()) as u32))
                    {
                        names[index as usize] = Some((*debug).into());
                        if opts.demangle {
                            literal.insert((1, index));
                        }
                    }
                }
            }
            for (index, (r, _)) in weak_functions.iter().enumerate() {
                names[weak_start as usize + index] = Some(objects[r.0].symbols[r.1].name.into());
            }
            if opts.shared_memory {
                names[tls_id as usize] = Some("__wasm_init_tls".into());
            }
            if emit_memory_init {
                names[init_memory_id as usize] = Some("__wasm_init_memory".into());
            }
            if opts.pic() {
                names[data_relocs_id as usize] = Some("__wasm_apply_data_relocs".into());
            }
            if emit_global_relocs {
                names[global_relocs_id as usize] = Some("__wasm_apply_global_relocs".into());
            }
            if emit_ctors {
                names[ctors_id as usize] = Some("__wasm_call_ctors".into());
            }
            for (&r, &index) in &wrapper_ids {
                names[index as usize] =
                    Some(format!("{}.command_export", objects[r.0].symbols[r.1].name).into());
            }
            let mut global_names = vec![None; output_global_count];
            for (i, g) in global_imports.iter().enumerate() {
                global_names[i] = Some(g.name.into());
            }
            for (name, &index) in &synthetic_global_ids {
                global_names[global_imports.len() + index as usize] = Some(name.as_str().into());
            }
            let mut table_names = vec![None; tables.imports.len() + tables.definitions.len()];
            for (i, (t, _)) in tables.imports.iter().enumerate() {
                table_names[i] = Some(t.name.into());
            }
            if let Some(index) = tables.indirect {
                table_names[index as usize] = Some(crate::tables::INDIRECT.into());
            }
            for &r in &symbols {
                let sym = &objects[r.0].symbols[r.1];
                if sym.kind == 2 {
                    global_names[values[&r] as usize].get_or_insert_with(|| sym.name.into());
                }
                if sym.kind == 2
                    && let Some(debug) = objects[r.0].debug_names.get(&(7, sym.index))
                {
                    global_names[values[&r] as usize] = Some((*debug).into());
                    if opts.demangle {
                        literal.insert((7, values[&r] as u32));
                    }
                }
                if sym.kind == 5 {
                    table_names[values[&r] as usize].get_or_insert_with(|| sym.name.into());
                }
            }
            for (&r, &index) in &got {
                let sym = &objects[r.0].symbols[r.1];
                global_names[index as usize].get_or_insert_with(|| {
                    format!(
                        "GOT.{}.internal.{}",
                        if sym.kind == 0 { "func" } else { "data" },
                        crate::metadata::display_name(&sym.name, opts.demangle)
                    )
                    .into()
                });
            }
            let mut data_names = vec![None; output_data_count as usize];
            for (index, &(oi, di)) in passive_data.iter().enumerate() {
                data_names[index] = Some(objects[oi].data_names[di].into());
            }
            if opts.pic() && !opts.shared_memory {
                if data_end != 0 {
                    data_names[passive_data.len()] = Some(".data".into());
                }
            } else {
                for segment in &output_segments {
                    if let Some(index) = segment.runtime.index {
                        data_names[index as usize] = Some(segment.name.as_str().into());
                    }
                }
            }
            let maps = [
                (1, names),
                (5, table_names),
                (7, global_names),
                (9, data_names),
            ];
            (maps, literal)
        };
        if let Some(pool) = archive_pool
            .as_deref()
            .filter(|pool| staged.is_none() && code_offset >= 256 * 1024 && pool.current_num_threads() > 2)
        {
            // Types and code are immutable now. Include name collection, not
            // just rendering, in the work overlapped with body validation.
            let (checked, tail) = pool.join(
                || {
                    if code_offset >= 2 * 1024 * 1024 {
                        let (checked, file) = pool.join(
                            || crate::validate::with_pool(&output, pool),
                            || crate::output::Prepared::new(&opts.output, &output),
                        );
                        // Delay I/O errors until normal publication, after all
                        // validation and fatal-warning checks have completed.
                        prepared = Some(file);
                        checked
                    } else {
                        crate::validate::with_pool(&output, pool)
                    }
                },
                || {
                    let (maps, literal) = collect_names();
                    let mut tail = Vec::new();
                    crate::metadata::names(&mut tail, opts, &maps, &literal, Some(pool));
                    tail
                },
            );
            validation = Some((output.len(), checked));
            output.extend(tail);
        } else {
            let (maps, literal) = collect_names();
            let mut mangled_bytes = 0usize;
            let overlap = staged.is_none() && opts.demangle
                && output.len() >= 128 * 1024
                && maps
                    .iter()
                    .filter(|(kind, _)| matches!(kind, 1 | 7))
                    .any(|(kind, names)| {
                        names.iter().enumerate().any(|(index, symbol)| {
                            let Some(symbol) = symbol else { return false };
                            if symbol.starts_with("_Z") && !literal.contains(&(*kind, index as u32))
                            {
                                mangled_bytes = mangled_bytes.saturating_add(symbol.len());
                            }
                            mangled_bytes >= 64 * 1024
                        })
                    });
            if let Some(pool) = archive_pool
                .as_deref()
                .filter(|pool| overlap && pool.current_num_threads() >= 2)
            {
                // Only custom metadata is appended from this point. Validate the
                // immutable core while the same bounded pool renders its names.
                let (checked, tail) = pool.join(
                    || crate::validate::with_pool(&output, pool),
                    || {
                        let mut tail = Vec::new();
                        crate::metadata::names(&mut tail, opts, &maps, &literal, Some(pool));
                        tail
                    },
                );
                validation = Some((output.len(), checked));
                output.extend(tail);
            } else {
                crate::metadata::names(&mut output, opts, &maps, &literal, archive_pool.as_deref());
            }
        }
    }
    timer.phase(if validation.is_some() {
        "wasm-names-and-validation"
    } else {
        "wasm-names"
    });
    crate::metadata::append(&mut output, &objects, &active, features, opts);
    if validation.is_none()
        && code_offset >= 64 * 1024
        && let Some(pool) = archive_pool
            .as_deref()
            .filter(|pool| pool.current_num_threads() > 1)
    {
        // Reuse workers already started by input or archive processing. The
        // validator still checks its job sizes before distributing bodies.
        // Keep the immutable output on its existing pool for substantial-code
        // validation. Return any error through the normal publication path.
        validation = Some((output.len(), crate::validate::with_pool(&output, pool)));
        timer.phase("wasm-core-validation");
    }
    if opts.print_map || opts.map.is_some() {
        let segment_index = crate::segments::AddressIndex::new(&output_segments);
        let rows = symbols
            .iter()
            .map(|&r| {
                let s = &objects[r.0].symbols[r.1];
                let value = values[&r];
                let location = if s.kind == 0 {
                    crate::reports::Location::Function(value as u32)
                } else if s.kind == 1 {
                    let segment = segment_index.containing(value).map(|i| &output_segments[i]);
                    let (index, offset) = if opts.pic() && !opts.shared_memory {
                        ((data_end != 0).then_some(0), value)
                    } else {
                        (
                            segment.and_then(|o| o.runtime.index),
                            segment.map_or(0, |o| value - o.runtime.address),
                        )
                    };
                    crate::reports::Location::Data {
                        segment: index,
                        offset,
                        address: value,
                    }
                } else {
                    crate::reports::Location::Index(value)
                };
                crate::reports::MapSymbol {
                    location,
                    size: s.size,
                    name: s.name.to_owned(),
                    source: objects[r.0].name.clone(),
                }
            })
            .collect();
        crate::reports::map(opts, &output, imports.len() as u32, rows)?;
    }
    Ok(Linked {
        bytes: output,
        validation,
        staged,
        prepared,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parallel_definition_buckets_preserve_winners_and_conflict_fallback() {
        for (mode, symbols_per_object) in (0..7).flat_map(|mode| [17, 257, 2057, 8193].map(|size| (mode, size))) {
            let inputs: Vec<_> = (0..8)
                .map(|oi| {
                    let mut bytes = b"\0asm\x01\0\0\0".to_vec();
                    let ty = if mode == 5 && oi % 2 == 1 {
                        &[1, 0x60, 1, 0x7f, 0][..]
                    } else {
                        &[1, 0x60, 0, 0][..]
                    };
                    section(&mut bytes, 1, ty);
                    section(&mut bytes, 3, &[1, 0]);
                    section(&mut bytes, 10, &[1, 2, 0, 0x0b]);
                    let mut symbols = Vec::new();
                    uint(&mut symbols, symbols_per_object);
                    for si in 0..symbols_per_object {
                        let weak = mode == 1 || (mode == 2 && oi != 1) || mode == 5;
                        symbols.extend([0, u8::from(weak), 0]);
                        name(
                            &mut symbols,
                            &if mode == 0 {
                                format!("symbol-{oi}-{si}")
                            } else {
                                format!("symbol-{si}")
                            },
                        );
                    }
                    let mut linking = Vec::new();
                    name(&mut linking, "linking");
                    linking.push(2);
                    section(&mut linking, 8, &symbols);
                    section(&mut bytes, 0, &linking);
                    bytes
                })
                .collect();
            let objects: Vec<_> = inputs
                .iter()
                .enumerate()
                .map(|(oi, bytes)| Object::parse(format!("{oi}.o"), bytes).unwrap())
                .collect();
            let active = [true; 8];
            let mut opts = Options::default();
            opts.allow_multiple_definition = mode == 3;
            let mut lto = crate::lto::Lto::new();
            if mode == 6 {
                lto.generated.push(1);
                lto.winning_bitcode
                    .extend((0..symbols_per_object).map(|si| format!("symbol-{si}")));
            }
            let serial =
                select_definitions(&objects, &active, &opts, &mut vec![], &lto, None).unwrap();
            let expected = serial.as_ref().map(|defs| {
                defs.iter()
                    .map(|(&k, &v)| (k, v))
                    .collect::<BTreeMap<_, _>>()
            });
            let mut names = crate::names::Names::default();
            // Provider IDs need not follow selected definition order.
            for object in objects.iter().rev() {
                for symbol in &object.symbols {
                    names.intern_input(symbol.name);
                }
            }
            let mut slots = Vec::new();
            let complete = objects.iter().enumerate().all(|(oi, object)| {
                object.symbols.iter().enumerate().all(|(si, symbol)| {
                    record_definition(
                        &mut slots,
                        names.find(symbol.name).unwrap(),
                        &objects,
                        &opts,
                        &lto,
                        (oi, si),
                    ).is_some()
                })
            });
            assert_eq!(complete, expected.is_some(), "retained fallback, mode {mode}");
            if complete {
                let defs = Definitions::Interned { names, slots };
                assert_eq!(
                    defs.iter().map(|(&k, &v)| (k, v)).collect::<BTreeMap<_, _>>(),
                    expected.clone().unwrap(),
                );
            }
            for threads in [1, 2, 8] {
                let pool = rayon::ThreadPoolBuilder::new()
                    .num_threads(threads)
                    .build()
                    .unwrap();
                let parallel = parallel_definitions(&objects, &active, &opts, &lto, &pool);
                assert_eq!(
                    parallel.as_ref().map(|defs| defs
                        .iter()
                        .map(|(&k, &v)| (k, v))
                        .collect::<BTreeMap<_, _>>()),
                    expected,
                    "mode {mode}, threads {threads}"
                );
                if let Some(defs) = parallel {
                    let mut copied = defs.clone();
                    assert_eq!(copied.insert("new-alias", (7, 0)), None);
                    assert_eq!(copied.insert("new-alias", (6, 0)), Some((7, 0)));
                    *copied.entry("new-alias").or_insert((5, 0)) = (4, 0);
                    assert_eq!(copied["new-alias"], (4, 0));
                    assert!(!defs.contains_key("new-alias"));
                    for (&key, &value) in defs.iter() {
                        assert_eq!(defs.get(key), Some(&value));
                    }
                }
            }
        }
    }

    #[test]
    fn definitions_keep_input_and_generated_names_after_object_changes() {
        let storage = bald_input_storage::LinkStorage::new();
        let mut bytes = b"\0asm\x01\0\0\0".to_vec();
        let mut symbols = vec![2];
        for label in ["borrowed", "renamed"] {
            symbols.push(1);
            uint(&mut symbols, 0x200); // absolute data symbol, no segment
            name(&mut symbols, label);
            symbols.extend_from_slice(&[0, 0, 0]);
        }
        let mut linking = vec![];
        name(&mut linking, "linking");
        linking.extend_from_slice(&[2, 8]);
        blob(&mut linking, &symbols);
        section(&mut bytes, 0, &linking);
        let mut objects = vec![Object::parse("names.o".into(), &bytes).unwrap()];
        objects[0].symbols[1].name = storage.retain("owned".to_owned());
        let generated_name = objects[0].symbols[1].name.as_ptr();
        let input_name = objects[0].symbols[0].name.as_ptr();
        let (defs, _) = definitions(
            &objects,
            &[true],
            &Options::default(),
            &mut vec![],
            &crate::lto::Lto::new(),
            None,
        )
        .unwrap();
        let key = defs.get_key_value("borrowed").unwrap().0;
        assert_eq!(key.as_ptr(), input_name);
        assert_eq!(
            defs.get_key_value("owned").unwrap().0.as_ptr(),
            generated_name
        );
        objects[0].symbols[1].name = storage.retain("owned.changed".to_owned());
        drop(objects);
        assert_eq!(defs["borrowed"], (0, 0));
        assert_eq!(defs["owned"], (0, 1));
    }

    #[test]
    fn eager_batch_keeps_first_error_and_small_work_serial() {
        let small = vec![0; 16];
        let large = vec![0; 256 * 1024];
        for threads in [1, 2, 8] {
            let opts = Options {
                threads: Some(threads),
                ..Options::default()
            };
            let environment = bald_env::WorkerConfig::default();
            for (bytes, count) in [(&small, 2), (&large, 1), (&large, 2)] {
                let mut pool = None;
                let mut batch = EagerInputs(
                    (0..count)
                        .map(|i| (format!("bad-{i}.o"), bytes.as_slice()))
                        .collect(),
                );
                let error = batch.parse(&opts, environment, &mut pool).err().unwrap();
                assert!(format!("{error:#}").contains("bad-0.o"));
                assert!(!format!("{error:#}").contains("bad-1.o"));
                assert_eq!(
                    pool.is_some(),
                    threads > 1 && count > 1 && bytes.len() >= 256 * 1024
                );
                if let Some(pool) = &pool {
                    assert_eq!(pool.current_num_threads(), threads);
                }
                assert!(batch.0.is_empty());
            }
            // Scheduling the later large object first must not change which
            // malformed input is reported first.
            let mut pool = None;
            let mut batch = EagerInputs(vec![
                ("first-small.o".into(), small.as_slice()),
                ("later-large.o".into(), large.as_slice()),
            ]);
            let error = batch.parse(&opts, environment, &mut pool).err().unwrap();
            assert!(format!("{error:#}").contains("first-small.o"));
            assert!(!format!("{error:#}").contains("later-large.o"));
            assert!(batch.0.is_empty());
        }
    }

    #[test]
    fn wasm_refinement_preserves_wider_input_pool_budgets() {
        let environment = bald_env::WorkerConfig::default();
        for inputs in [129, 256, 512] {
            let opts = Options {
                inputs: vec![(std::path::PathBuf::new(), false); inputs],
                ..Options::default()
            };
            let bytes = 6 * 1024 * 1024;
            let expected = bald_pool::build_sized(
                environment, None, inputs, Some(bytes as u64), false, false,
            ).unwrap().current_num_threads();
            let actual = ArchivePool::new(&opts, environment, bytes).unwrap();
            assert_eq!(actual.current_num_threads(), expected);
        }
    }

    #[test]
    fn archive_pool_lifetime_and_worker_budget() {
        // Caller registration is thread-local and deliberately lasts until
        // thread exit. Isolate each one-shot invocation from the test runner.
        for (threads, bytes) in [1, 2, 4, 8].into_iter().flat_map(|threads| [1024, 6 * 1024 * 1024].map(|bytes| (threads, bytes))) {
            std::thread::spawn(move || {
                let mut opts = Options {
                    threads: Some(threads),
                    ..Options::default()
                };
                let environment = bald_env::WorkerConfig::default();
                for _ in 0..3 {
                    let pool = ArchivePool::new(&opts, environment, bytes).unwrap();
                    assert!(matches!(pool, ArchivePool::Scoped(_)));
                    assert_eq!(pool.current_num_threads(), threads);
                    assert_eq!(rayon::current_thread_index(), None);
                    assert_ne!(
                        pool.install(|| std::thread::current().id()),
                        std::thread::current().id()
                    );
                }
                assert_eq!(rayon::current_thread_index(), None);
                opts.lto_worker.process_lifetime = true;
                let caller = std::thread::current().id();
                let pool = ArchivePool::new(&opts, environment, bytes).unwrap();
                assert!(matches!(pool, ArchivePool::Process(_)));
                assert_eq!(pool.current_num_threads(), threads);
                assert_eq!(rayon::current_thread_index(), Some(0));
                assert_eq!(pool.install(|| std::thread::current().id()), caller);
                // Nested callers must not try to register the same thread a
                // second time, nor adopt the containing executor's lifetime.
                let nested = ArchivePool::new(&opts, environment, bytes).unwrap();
                assert!(matches!(nested, ArchivePool::Scoped(_)));
                assert_eq!(nested.current_num_threads(), threads);
            })
            .join()
            .unwrap();
        }
        for bytes in [1024, 4 * 1024 * 1024 - 1, 4 * 1024 * 1024, 8 * 1024 * 1024 - 1, 8 * 1024 * 1024, 64 * 1024 * 1024] {
            std::thread::spawn(move || {
                let mut opts = Options::default();
                let environment = bald_env::WorkerConfig::default();
                let expected = ArchivePool::new(&opts, environment, bytes).unwrap();
                let workers = expected.current_num_threads();
                if (4 * 1024 * 1024..8 * 1024 * 1024).contains(&bytes) {
                    assert_eq!(workers, bald_pool::threads(environment, None).clamp(1, 8));
                }
                drop(expected);
                opts.lto_worker.process_lifetime = true;
                let caller = std::thread::current().id();
                let pool = ArchivePool::new(&opts, environment, bytes).unwrap();
                assert!(matches!(pool, ArchivePool::Process(_)));
                assert_eq!(pool.current_num_threads(), workers);
                assert_eq!(pool.install(|| std::thread::current().id()), caller);
            })
            .join()
            .unwrap();
        }
    }
}
