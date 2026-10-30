use crate::{
    Options,
    object::{Chunk, Object, Symbol, TRAP_BODY},
};
use anyhow::{Context, Result, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_binary::Ref;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_resolution::link::{
    function_type_index, resolve, same_function_type, signature_mismatch,
};
use hashbrown::{HashMap, HashSet};
use std::collections::BTreeMap;

pub fn select_comdats<'a>(
    objects: &mut [Object<'a>],
    active: &[bool],
    selected: &mut HashSet<&'a str>,
) {
    for (o, _) in objects
        .iter_mut()
        .zip(active)
        .filter(|(_, active)| **active)
    {
        if o.comdats.is_empty() {
            continue;
        }
        for c in o
            .code
            .iter_mut()
            .chain(o.data.iter_mut())
            .chain(o.defined_globals.iter_mut())
            .chain(o.custom.iter_mut().map(|custom| &mut custom.chunk))
        {
            c.discarded = false;
        }
        o.discarded_tags.fill(false);
        for group in &o.comdats {
            let discard = o.rejected_comdats.contains(group.name) || !selected.insert(group.name);
            for &(kind, index) in &group.entries {
                match kind {
                    0 => o.data[index as usize].discarded = discard,
                    1 => o.code[index as usize - o.imports.len()].discarded = discard,
                    2 => o.defined_globals[index as usize - o.globals.len()].discarded = discard,
                    3 => o.discarded_tags[index as usize - o.tag_imports.len()] = discard,
                    // Linker metadata sections (name, producers, ...) are not
                    // input chunks and have nothing to discard.
                    5 => {
                        for custom in o.custom.iter_mut().filter(|c| c.section == index as usize) {
                            custom.chunk.discarded = discard;
                        }
                    }
                    _ => unreachable!(),
                }
            }
        }
    }
}

pub fn definitions<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    warnings: &mut Vec<String>,
    lto: &crate::lto::Lto,
    pool: Option<&rayon::ThreadPool>,
    first: &[Ref],
) -> Result<(
    Definitions<'a>,
    BTreeMap<String, crate::variants::Resolution>,
)> {
    let key = opts.replan.as_ref().and_then(|_| {
        bald_wasm_definition_cache::selection::proof(
            objects,
            active,
            opts,
            &lto.generated,
            lto.winning_bitcode.iter(),
        )
    });
    if let Some((session, key)) = opts.replan.as_deref().zip(key.as_ref())
        && let Some(defs) = bald_wasm_definition_cache::selection::load(session, key, objects)
    {
        return Ok((defs, BTreeMap::new()));
    }
    let before = warnings.len();
    let result = definitions_fresh(objects, active, opts, warnings, lto, pool, first)?;
    if result.1.is_empty()
        && warnings.len() == before
        && let Some((session, key)) = opts.replan.as_deref().zip(key.as_ref())
    {
        bald_wasm_definition_cache::selection::record(session, key, objects, &result.0);
    }
    Ok(result)
}

fn definitions_fresh<'a>(
    objects: &[Object<'a>],
    active: &[bool],
    opts: &Options,
    warnings: &mut Vec<String>,
    lto: &crate::lto::Lto,
    pool: Option<&rayon::ThreadPool>,
    first: &[Ref],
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
    let variants = crate::variants::analyze(objects, active, opts, warnings, first)?;
    let defs = select_definitions(objects, active, opts, warnings, lto, Some(&variants))?
        .expect("variant-aware definition selection is complete");
    Ok((defs, variants))
}

// Ordinary selection has no diagnostic side effects. Exceptional conflicts
// retry the ordered variant/diagnostic pass after all workers finish.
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
    Some(if rank(symbol) > rank(prev) { new } else { old })
}

/// As in wasm-ld, a definition met first keeps its name against an equally
/// strong one listed before it: one in a member that its own object, still
/// being parsed, extracted (see load_order::Order::first_definitions).
pub fn keep_first_definitions<'a>(
    objects: &[Object<'a>],
    lto: &crate::lto::Lto,
    defs: &mut Definitions<'a>,
    first: &[Ref],
) {
    for &r in first {
        let symbol = &objects[r.0].symbols[r.1];
        let Some(&current) = defs.get(symbol.name) else {
            continue;
        };
        let other = &objects[current.0].symbols[current.1];
        if current != r
            && other.kind == symbol.kind
            && rank(symbol) >= rank(other)
            && !objects[r.0].discarded(symbol)
            && !lto.winning_bitcode.contains(symbol.name)
            && (symbol.kind != 0 || same_function_type(objects, r, current).unwrap_or(false))
        {
            defs.insert(symbol.name, r);
        }
    }
}

/// Definition strength: weak < common < strong.
fn rank(s: &Symbol) -> u8 {
    if s.weak() {
        0
    } else if s.common() {
        1
    } else {
        2
    }
}

// Archive closure supplies the same definitions in input order as the final
// selection pass. Reuse its name IDs, but defer all exceptional diagnostics to
// the full pass so signature conflicts keep their diagnostic precedence.
pub fn record_definition<'a>(
    slots: &mut Vec<Option<(&'a str, Ref)>>,
    id: usize,
    objects: &[Object<'a>],
    opts: &Options,
    lto: &crate::lto::Lto,
    new: Ref,
) -> Option<()> {
    if objects[new.0].discarded(&objects[new.0].symbols[new.1]) {
        return Some(());
    }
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
    if begin != jobs.len() {
        groups.push(&jobs[begin..]);
    }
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
                let mut table = HashMap::with_capacity_and_hasher(capacity, hasher);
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
                // Like wasm-ld, name the symbol demangled unless --no-demangle.
                let message = format!(
                    "duplicate symbol {} in {} and {}",
                    bald_args_diagnostics::symbol_name(s.name.as_bytes(), opts.demangle, true),
                    member(&objects[pi].name),
                    member(&o.name)
                );
                ensure!(opts.no_inhibit_exec, "{message}");
                warnings.push(message);
            }
            if rank(s) > rank(prev)
                || (duplicate && opts.no_inhibit_exec && !opts.allow_multiple_definition)
            {
                entry.insert((oi, si));
            }
        }
    }
    Ok(Some(defs))
}

pub fn add_export(exports: &mut BTreeMap<String, Ref>, name: String, target: Ref) -> Result<()> {
    if let Some(previous) = exports.insert(name.clone(), target) {
        ensure!(previous == target, "conflicting export name: {name}");
    }
    Ok(())
}

pub fn function_signature_is(objects: &[Object<'_>], r: Ref, params: &[u32]) -> Result<bool> {
    let ty = objects[r.0]
        .type_info
        .function(function_type_index(objects, r)?)?;
    Ok(ty.params() == params && ty.results().is_empty())
}
// An unresolved function's direct calls determine its import signature.
// Address-only declarations can use that signature too, without changing the
// independent call_indirect types at their use sites. Normalize the input import
// types so final and partial output share the existing import/resolution paths.
pub fn normalize_import_signatures(
    objects: &mut [Object<'_>],
    active: &[bool],
    defs: &Definitions<'_>,
) -> Result<()> {
    let mut groups = HashMap::<&str, Vec<Ref>>::new();
    for (oi, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
        for (si, s) in object.symbols.iter().enumerate() {
            if s.kind == 0 && s.undefined() && !s.local() && !defs.contains_key(s.name) {
                groups.entry(s.name).or_default().push((oi, si));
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
            objects[oi].type_info.read(&bytes)?;
            base + source_ty as usize
        };
        let object = &mut objects[oi];
        object.imports[object.symbols[si].index as usize].ty = ty as u32;
    }
    Ok(())
}
pub fn recover_signature_mismatches<'a>(
    objects: &mut [Object<'a>],
    active: &[bool],
    defs: &Definitions<'_>,
    diagnostics: &bald_args_diagnostics::Diagnostics,
    storage: &'a bald_input_storage::LinkStorage,
    cache: Option<&crate::values::ResolutionCache>,
    aliases: Option<&[Ref]>,
) -> Result<HashSet<Ref>> {
    let mut mismatched_declarations = Vec::new();
    // wasm-ld warns once for each signature the name is called with, naming
    // the first object that calls it so.
    let mut warned: Vec<Ref> = Vec::new();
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
        bald_wasm_resolution::link::check_data_tls(objects, (i, si), target)?;
        if s.kind == 0 && !same_function_type(objects, (i, si), target)? {
            // --wrap renames the wrapped definition, whose body its __real_
            // alias keeps, after the wrapper; its signature can differ.
            if !s.undefined() && s.name.starts_with("__wrap_") {
                return Ok(());
            }
            ensure!(
                s.undefined() && !other.undefined(),
                "function signature mismatch for {}",
                s.name
            );
            if !o.is_called_directly(si) {
                return Ok(());
            }
            if !(warned.iter()).any(|&r| {
                objects[r.0].symbols[r.1].name == s.name
                    && same_function_type(objects, r, (i, si)).unwrap_or(false)
            }) {
                warned.push((i, si));
                let message = signature_mismatch(objects, s.name, (i, si), target)?;
                diagnostics.warn(format_args!("{message}"));
            }
            mismatched_declarations.push((i, si));
        }
        Ok(())
    };
    match aliases {
        Some(aliases) => {
            for &(i, si) in aliases {
                let object = &objects[i];
                let symbol = &object.symbols[si];
                if !symbol.local() {
                    inspect(i, si, object, symbol)?;
                }
            }
        }
        None => {
            for (i, object) in objects.iter().enumerate().filter(|(i, _)| active[*i]) {
                for (si, symbol) in object
                    .symbols
                    .iter()
                    .enumerate()
                    .filter(|(_, symbol)| !symbol.local())
                {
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

pub fn make_signature_stub<'a>(
    objects: &mut [Object<'a>],
    (oi, si): Ref,
    storage: &'a bald_input_storage::LinkStorage,
) -> Result<()> {
    let object = &mut objects[oi];
    let old_index = object.symbols[si].index;
    let initializer = object.global_refs.iter().flatten().any(|reference| {
        reference.kind == 0
            && reference.index == old_index
            && object.initializer_symbol(reference).ok() == Some(si)
    });
    object.initializer_symbols.take();
    let symbol = &mut object.symbols[si];
    let ty = if (symbol.index as usize) < object.imports.len() {
        object.imports[symbol.index as usize].ty
    } else {
        object.functions[symbol.index as usize - object.imports.len()]
    };
    symbol.index = (object.imports.len() + object.code.len()).try_into()?;
    if initializer {
        for reference in object.global_refs.iter_mut().flatten() {
            if reference.kind == 0 && reference.index == old_index {
                reference.index = symbol.index;
            }
        }
    }
    symbol.flags = (symbol.flags & !(0x10 | 0x20 | 3)) | 2 | 4;
    symbol.name = storage.retain(format!("signature_mismatch:{}", symbol.name));
    object.functions.push(ty);
    object.code.push(Chunk::new(TRAP_BODY, 0));
    Ok(())
}

pub fn align(n: u64, power: u32) -> Result<u64> {
    let alignment = 1u64.checked_shl(power).context("alignment overflow")?;
    bald_arithmetic::checked_align_up_pow2(n, alignment).context("linear memory overflow")
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_wasm_binary::binary::{blob, name, section, uint};
    use bald_wasm_inputs::inputs::{ArchivePool, EagerInputs};

    #[test]
    fn parallel_definition_buckets_preserve_winners_and_conflict_fallback() {
        for (mode, symbols_per_object) in
            (0..7).flat_map(|mode| [17, 257, 2057, 8193].map(|size| (mode, size)))
        {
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
                .map(|(oi, bytes)| crate::parse::parse(format!("{oi}.o"), bytes).unwrap())
                .collect();
            let active = [true; 8];
            let opts = Options {
                allow_multiple_definition: mode == 3,
                ..Options::default()
            };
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
                    )
                    .is_some()
                })
            });
            assert_eq!(
                complete,
                expected.is_some(),
                "retained fallback, mode {mode}"
            );
            if complete {
                let defs = Definitions::Interned { names, slots };
                assert_eq!(
                    defs.iter()
                        .map(|(&k, &v)| (k, v))
                        .collect::<BTreeMap<_, _>>(),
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
        let mut objects = vec![crate::parse::parse("names.o".into(), &bytes).unwrap()];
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
            &[],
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
            let expected =
                bald_pool::build_sized(environment, None, inputs, Some(bytes as u64), false, false)
                    .unwrap()
                    .current_num_threads();
            let actual = ArchivePool::new(&opts, environment, bytes).unwrap();
            assert_eq!(actual.current_num_threads(), expected);
        }
    }

    #[test]
    fn archive_pool_lifetime_and_worker_budget() {
        // Caller registration is thread-local and deliberately lasts until
        // thread exit. Isolate each one-shot invocation from the test runner.
        for (threads, bytes) in [1, 2, 4, 8]
            .into_iter()
            .flat_map(|threads| [1024, 6 * 1024 * 1024].map(|bytes| (threads, bytes)))
        {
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
                opts.lto_adapter.process_lifetime = true;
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
        for bytes in [
            1024,
            4 * 1024 * 1024 - 1,
            4 * 1024 * 1024,
            8 * 1024 * 1024 - 1,
            8 * 1024 * 1024,
            64 * 1024 * 1024,
        ] {
            std::thread::spawn(move || {
                let mut opts = Options::default();
                let environment = bald_env::WorkerConfig::default();
                let expected = ArchivePool::new(&opts, environment, bytes).unwrap();
                let workers = expected.current_num_threads();
                if (4 * 1024 * 1024..8 * 1024 * 1024).contains(&bytes) {
                    assert_eq!(workers, bald_pool::threads(environment, None).clamp(1, 8));
                }
                drop(expected);
                opts.lto_adapter.process_lifetime = true;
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
