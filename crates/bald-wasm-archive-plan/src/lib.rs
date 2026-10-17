//! Retained ordered native archive closure with current object bodies.
mod linking;
mod proof;
mod variants;
use bald_relink_reuse::Key;
use bald_wasm_archive_resolve::archive_resolve::{Resolved, ResolvedInputs};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::Object;
use serde::{Deserialize, Serialize};
use std::borrow::Cow;
use std::collections::BTreeMap;
#[derive(Serialize, Deserialize)]
enum Source {
    Eager(usize),
    Member(usize),
    Generated(usize, usize),
}
#[derive(Serialize, Deserialize)]
struct ObjectState {
    source: Source,
    code: Vec<bool>,
    data: Vec<bool>,
    globals: Vec<bool>,
    tags: Vec<bool>,
}
#[derive(Serialize, Deserialize)]
struct Record {
    rounds: Vec<bald_wasm_lto::replay::Round>,
    generated: Vec<Vec<[u8; 16]>>,
    objects: Vec<ObjectState>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    custom: Vec<(usize, Vec<bool>)>,
    active: Vec<bool>,
    definitions: Vec<(String, (usize, usize))>,
    variants: BTreeMap<String, bald_wasm_variants::variants::Resolution>,
    warnings: Vec<String>,
    rows: Vec<(String, String, String)>,
    roots: Vec<String>,
    wrapped: Vec<String>,
    stubs: BTreeMap<String, Vec<String>>,
}
fn prefix(input: &ResolvedInputs<'_, '_>) -> Option<[u8; 16]> {
    if input.opts.lto_adapter.index_only {
        return None;
    }
    let mut key = Key::with_capacity(512);
    key.bytes(b"wasm-archive-plan-v6");
    for (name, bytes) in input.lto.raw_inputs() {
        key.bytes(name.as_bytes());
        key.bytes(bytes);
    }
    key.bytes(
        format!(
            "{:?}|{:?}",
            input.bitcode_positions, input.library_positions
        )
        .as_bytes(),
    );
    let opts = input.opts;
    key.bytes(
        format!(
            "{:?}|{:?}|{:?}|{:?}|{:?}|{}|{}|{}|{}|{}",
            opts.command_line,
            opts.entry,
            opts.exports,
            opts.export_if_defined,
            opts.wrap_order,
            opts.relocatable,
            opts.shared,
            opts.export_all,
            opts.export_dynamic,
            opts.gc
        )
        .as_bytes(),
    );
    key.bytes(
        format!(
            "{:?}|{:?}|{}",
            opts.undefined,
            opts.wrap,
            opts.why_extract.is_some()
        )
        .as_bytes(),
    );
    let active = vec![true; input.objects.len()];
    key.bytes(&bald_wasm_definition_cache::key(
        &input.objects,
        &active,
        opts,
        &[],
        std::iter::empty::<&str>(),
    )?);
    for object in &input.objects {
        key.bytes(
            format!(
                "{:?}|{:?}|{:?}|{:?}|{:?}",
                object.comdats,
                object.exports,
                object.constructors,
                object.imports,
                object.data_names
            )
            .as_bytes(),
        );
        for symbol in 0..object.symbols.len() {
            key.word(u64::from(object.is_called_directly(symbol)));
        }
    }
    // Native selection uses member/eager coordinates. Physical names are
    // consulted only for LTO input-order replay, whose module identities must
    // remain exact; ordinary member offsets can move after code growth.
    if input.lto.input_count() != 0
        || input
            .lazy
            .iter()
            .any(|m| bald_llvm_lto::is_bitcode(m.bytes))
    {
        key.bytes(format!("{:?}", input.input_names).as_bytes());
    }
    key.bytes(format!("{:?}", input.lazy_positions).as_bytes());
    let mut shared: Vec<_> = input.shared_definitions.iter().collect();
    shared.sort_by_key(|(name, _)| *name);
    let mut stubs: Vec<_> = input.stubs.iter().collect();
    stubs.sort_by_key(|(name, _)| *name);
    key.bytes(format!("{shared:?}|{stubs:?}").as_bytes());
    Some(key.finish())
}
fn members(prefix: [u8; 16], input: &ResolvedInputs<'_, '_>, precise: bool) -> [u8; 16] {
    let mut key = Key::with_capacity(64 + input.lazy.len().saturating_mul(64));
    key.bytes(&prefix);
    key.word(u64::from(precise));
    key.word(input.lazy.len() as u64);
    for member in &input.lazy {
        let bitcode = bald_llvm_lto::is_bitcode(member.bytes);
        key.word(u64::from(bitcode));
        if bitcode || !precise {
            // Exact hits keep the original bulk-byte proof, including physical
            // names. Only the semantic path needs stable member identities.
            key.bytes(member.name.as_bytes());
            key.bytes(member.bytes);
        } else {
            let (prefix, suffix) = bald_input_archive::display_name_parts(member.name);
            key.compact_bytes(prefix.as_bytes());
            key.compact_bytes(suffix.as_bytes());
            key.word(member.definitions.len() as u64);
            for name in &member.definitions {
                key.compact_bytes(name.as_bytes());
            }
        }
    }
    key.finish()
}

fn state(source: Source, object: &Object<'_>) -> ObjectState {
    ObjectState {
        source,
        code: object.code.iter().map(|c| c.discarded).collect(),
        data: object.data.iter().map(|c| c.discarded).collect(),
        globals: object.defined_globals.iter().map(|c| c.discarded).collect(),
        tags: object.discarded_tags.clone(),
    }
}
fn matches(state: &ObjectState, object: &Object<'_>) -> bool {
    state.code.len() == object.code.len()
        && state.data.len() == object.data.len()
        && state.globals.len() == object.defined_globals.len()
        && state.tags.len() == object.tags.len()
}
fn apply(state: &ObjectState, object: &mut Object<'_>) {
    for (chunk, &discarded) in object.code.iter_mut().zip(&state.code) {
        chunk.discarded = discarded;
    }
    for (chunk, &discarded) in object.data.iter_mut().zip(&state.data) {
        chunk.discarded = discarded;
    }
    for (chunk, &discarded) in object.defined_globals.iter_mut().zip(&state.globals) {
        chunk.discarded = discarded;
    }
    object.discarded_tags.clone_from(&state.tags);
}
pub fn run<'ctx, 'a>(input: ResolvedInputs<'ctx, 'a>) -> anyhow::Result<Option<Resolved<'a>>> {
    let Some(session) = input
        .opts
        .archive_order_reuse
        .clone()
        .or_else(|| input.opts.replan.clone())
    else {
        return bald_wasm_archive_resolve::archive_resolve::run(input);
    };
    run_cached(input, session)
}
// Cache-disabled links do not need retained-source snapshots or this frame.
#[inline(never)]
fn run_cached<'ctx, 'a>(
    mut input: ResolvedInputs<'ctx, 'a>,
    session: std::sync::Arc<bald_relink_reuse::Session>,
) -> anyhow::Result<Option<Resolved<'a>>> {
    let session = Some(session);
    let prefix = session.as_deref().and_then(|_| prefix(&input));
    let native = session.is_some()
        && input
            .lazy
            .iter()
            .any(|m| !bald_llvm_lto::is_bitcode(m.bytes));
    let exact = prefix.map(|base| members(base, &input, false));
    let mut precise = None;
    let retained = session.as_deref().zip(exact).and_then(|(session, key)| {
        if native {
            variants::exact(session, key).or_else(|| {
                precise = prefix.map(|base| members(base, &input, true));
                variants::load(session, precise?, |index| {
                    proof::native(input.lazy.get(index)?.bytes)
                })
            })
        } else {
            session
                .probe_plan("archive-closure", key)
                .map(|bytes| (key, bytes))
        }
    });
    'candidate: {
        if let Some(session) = session.as_deref()
            && let Some((key, bytes)) = retained
            && let Ok(record) = serde_json::from_slice::<Record>(&bytes)
        {
            let valid_sources = record.objects.iter().all(|state| match state.source {
                Source::Eager(index) => input
                    .objects
                    .get(index)
                    .is_some_and(|object| matches(state, object)),
                Source::Member(index) => input.lazy.get(index).is_some(),
                Source::Generated(round, index) => {
                    record.generated.get(round).is_some_and(|r| index < r.len())
                }
            });
            let references = record.definitions.iter().map(|(_, r)| *r).chain(
                record.variants.values().flat_map(|v| {
                    std::iter::once(v.selected).chain(
                        v.stubs
                            .iter()
                            .flat_map(|(r, refs)| std::iter::once(*r).chain(refs.iter().copied())),
                    )
                }),
            );
            if valid_sources
                && record.active.len() == record.objects.len()
                && references.clone().all(|r| r.0 < record.objects.len())
            {
                let sources: Vec<_> = input
                    .lto
                    .raw_inputs()
                    .chain(input.lazy.iter().map(|m| (m.name, m.bytes)))
                    .collect();
                let width = input.archive_pool.as_ref().map_or_else(
                    || bald_pool::threads(input.environment, input.opts.threads),
                    |p| p.current_num_threads(),
                );
                let mut generated = Vec::new();
                for round in &record.rounds {
                    generated.push(round.compile(
                        input.opts,
                        &sources,
                        width,
                        input.diagnostics,
                    )?);
                    input.timer.phase("wasm-lto-replay");
                }
                let digest = |bytes: &[u8]| {
                    let mut key = Key::default();
                    key.bytes(bytes);
                    key.finish()
                };
                let valid = generated
                    .iter()
                    .map(|round| round.iter().map(|bytes| digest(bytes)).collect::<Vec<_>>())
                    .collect::<Vec<_>>()
                    == record.generated;
                if !valid {
                    break 'candidate;
                }
                let mut members = Vec::with_capacity(record.objects.len());
                for state in &record.objects {
                    members.push(match state.source {
                        Source::Eager(_) => None,
                        Source::Generated(round, index) => {
                            let bytes = input
                                .storage
                                .retain(std::mem::take(&mut generated[round][index]));
                            Some(bald_wasm_parse::parse::parse_for_link(
                                input.opts,
                                format!("<LTO object {index}>"),
                                bytes,
                            )?)
                        }
                        Source::Member(index) => {
                            let member = &input.lazy[index];
                            let mut object = bald_wasm_parse::parse::parse_for_link(
                                input.opts,
                                member.name.to_owned(),
                                member.bytes,
                            )?;
                            object.lazy = true;
                            Some(object)
                        }
                    });
                }
                let object_at = |index: usize| match record.objects[index].source {
                    Source::Eager(eager) => &input.objects[eager],
                    Source::Member(_) | Source::Generated(_, _) => members[index].as_ref().unwrap(),
                };
                if record
                    .objects
                    .iter()
                    .enumerate()
                    .all(|(index, state)| matches(state, object_at(index)))
                    && record.custom.iter().all(|(index, mask)| {
                        *index < record.objects.len()
                            && mask.len() == object_at(*index).custom.len()
                    })
                    && references
                        .clone()
                        .all(|r| r.1 < object_at(r.0).symbols.len())
                {
                    let mut seen = std::collections::BTreeSet::new();
                    let unique = record.objects.iter().all(|state| match state.source {
                        Source::Eager(index) => seen.insert(index),
                        Source::Member(_) | Source::Generated(_, _) => true,
                    });
                    if unique {
                        let mut eager: Vec<_> = std::mem::take(&mut input.objects)
                            .into_iter()
                            .map(Some)
                            .collect();
                        let mut objects: Vec<_> = record
                            .objects
                            .iter()
                            .enumerate()
                            .map(|(index, state)| {
                                let mut object = match state.source {
                                    Source::Eager(i) => eager[i].take().unwrap(),
                                    Source::Member(_) | Source::Generated(_, _) => {
                                        let object = members[index].take().unwrap();
                                        bald_wasm_reports::reports::parsed(input.opts, &object);
                                        object
                                    }
                                };
                                apply(state, &mut object);
                                object
                            })
                            .collect();
                        for (index, mask) in &record.custom {
                            for (custom, &discarded) in objects[*index].custom.iter_mut().zip(mask)
                            {
                                custom.chunk.discarded = discarded;
                            }
                        }
                        let mut definitions = Definitions::new();
                        for (name, reference) in record.definitions {
                            let name = input.storage.retain(name);
                            definitions.insert(name.as_str(), reference);
                        }
                        session.accept_plan("archive-closure", key, bytes);
                        if native {
                            variants::remember(session, exact.unwrap(), key);
                        }
                        input.timer.phase("wasm-archive-reuse");
                        return Ok(Some(Resolved {
                            lto_rounds: record.rounds,
                            objects,
                            active: record.active,
                            archive_pool: input.archive_pool,
                            defs: definitions,
                            variants: record.variants,
                            duplicate_warnings: record.warnings,
                            extraction_rows: record.rows,
                            roots: record.roots,
                            wrapped: record.wrapped,
                            stubs: record.stubs.into_iter().collect(),
                            lazy: input.lazy,
                            shared_definitions: input.shared_definitions,
                        }));
                    }
                }
            }
        }
    }
    if native && precise.is_none() {
        precise = prefix.map(|base| members(base, &input, true));
    }
    let key = if native { precise } else { exact };
    let eager: Vec<_> = input
        .objects
        .iter()
        .map(|o| {
            (
                Cow::Owned(o.name.clone()),
                o.file.as_ptr() as usize,
                o.file.len(),
            )
        })
        .collect();
    let lazy: Vec<_> = input
        .lazy
        .iter()
        .map(|m| {
            (
                Cow::Borrowed(m.name),
                m.bytes.as_ptr() as usize,
                m.bytes.len(),
            )
        })
        .collect();
    let result = bald_wasm_archive_resolve::archive_resolve::run(input)?;
    if let Some((session, key)) = session.as_deref().zip(key)
        && let Some(result) = &result
    {
        let mut used = std::collections::BTreeSet::new();
        let mut used_generated = std::collections::BTreeSet::new();
        let states: Option<Vec<_>> = result
            .objects
            .iter()
            .map(|o| {
                let matches = |(name, ptr, len): &(Cow<'_, str>, usize, usize)| {
                    *ptr == o.file.as_ptr() as usize
                        && *len == o.file.len()
                        && name.as_ref() == o.name
                };
                let source =
                    if let Some((index, _)) = eager
                        .iter()
                        .enumerate()
                        .find(|(index, source)| !used.contains(index) && matches(source))
                    {
                        used.insert(index);
                        Source::Eager(index)
                    } else {
                        match lazy.iter().position(matches) {
                            Some(i) => Source::Member(i),
                            None => {
                                let (r, i) = result.lto_rounds.iter().enumerate().find_map(
                                    |(r, round)| {
                                        round
                                            .generated
                                            .iter()
                                            .enumerate()
                                            .find(|(i, b)| {
                                                !used_generated.contains(&(r, *i))
                                                    && b.as_slice() == o.file
                                            })
                                            .map(|(i, _)| (r, i))
                                    },
                                )?;
                                used_generated.insert((r, i));
                                Source::Generated(r, i)
                            }
                        }
                    };
                Some(state(source, o))
            })
            .collect();
        if let Some(objects) = states {
            // Variants and diagnostic rows are owned serialized data; symbols
            // and current code bodies are reconstructed from this invocation.
            let mut definitions: Vec<_> = result
                .defs
                .iter()
                .map(|(name, r)| ((*name).to_owned(), *r))
                .collect();
            definitions.sort();
            {
                let variants = result.variants.clone();
                let record = Record {
                    rounds: result.lto_rounds.clone(),
                    generated: result
                        .lto_rounds
                        .iter()
                        .map(|r| {
                            r.generated
                                .iter()
                                .map(|bytes| {
                                    let mut k = Key::default();
                                    k.bytes(bytes);
                                    k.finish()
                                })
                                .collect()
                        })
                        .collect(),
                    custom: result
                        .objects
                        .iter()
                        .enumerate()
                        .filter(|(_, object)| object.custom.iter().any(|c| c.chunk.discarded))
                        .map(|(index, object)| {
                            (
                                index,
                                object.custom.iter().map(|c| c.chunk.discarded).collect(),
                            )
                        })
                        .collect(),
                    objects,
                    active: result.active.clone(),
                    definitions,
                    variants,
                    warnings: result.duplicate_warnings.clone(),
                    rows: result.extraction_rows.clone(),
                    roots: result.roots.clone(),
                    wrapped: result.wrapped.clone(),
                    stubs: result
                        .stubs
                        .iter()
                        .map(|(name, refs)| (name.clone(), refs.clone()))
                        .collect(),
                };
                if let Ok(bytes) = serde_json::to_vec(&record) {
                    if native {
                        let reads = record
                            .objects
                            .iter()
                            .filter_map(|state| match state.source {
                                Source::Member(index) => Some(index),
                                _ => None,
                            })
                            .collect();
                        let mut facts = vec![None; result.lazy.len()];
                        for (object, state) in result.objects.iter().zip(&record.objects) {
                            if let Source::Member(index) = state.source {
                                facts[index] = proof::object(object);
                            }
                        }
                        let data = variants::record(session, key, reads, &bytes, |index| {
                            facts.get(index).copied().flatten()
                        });
                        variants::remember(session, exact.unwrap(), data);
                    } else {
                        session.record(key, &bytes);
                    }
                }
            }
        }
    }
    Ok(result)
}
