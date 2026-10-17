//! Retained ordered native archive closure with current object bodies.
use bald_relink_reuse::Key;
use bald_wasm_archive_resolve::archive_resolve::{Resolved, ResolvedInputs};
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_object::object::Object;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
#[derive(Serialize, Deserialize)]
enum Source {
    Eager(usize),
    Member(usize),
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
    objects: Vec<ObjectState>,
    active: Vec<bool>,
    definitions: Vec<(String, (usize, usize))>,
    variants: BTreeMap<String, bald_wasm_variants::variants::Resolution>,
    warnings: Vec<String>,
    rows: Vec<(String, String, String)>,
    roots: Vec<String>,
    wrapped: Vec<String>,
    stubs: BTreeMap<String, Vec<String>>,
}
fn key(input: &ResolvedInputs<'_, '_>) -> Option<[u8; 16]> {
    // Code generation has its own compiler cache and must observe its current
    // runtime and side-output requests before native closure can be retained.
    if input.lto.dirty
        || !input.lto.generated.is_empty()
        || !input.lto.winning_bitcode.is_empty()
        || input.lto.input_count() != 0
        || input
            .lazy
            .iter()
            .any(|m| bald_llvm_lto::is_bitcode(m.bytes))
    {
        return None;
    }
    let mut key = Key::default();
    key.bytes(b"wasm-native-archive-plan-v1");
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
    key.bytes(
        format!(
            "{:?}|{:?}|{:?}",
            input.input_names, input.lazy_positions, input.library_positions
        )
        .as_bytes(),
    );
    let mut shared: Vec<_> = input.shared_definitions.iter().collect();
    shared.sort_by_key(|(name, _)| *name);
    let mut stubs: Vec<_> = input.stubs.iter().collect();
    stubs.sort_by_key(|(name, _)| *name);
    key.bytes(format!("{shared:?}|{stubs:?}").as_bytes());
    key.word(input.lazy.len() as u64);
    for member in &input.lazy {
        key.bytes(member.name.as_bytes());
        key.bytes(member.bytes);
    }
    Some(key.finish())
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
pub fn run<'ctx, 'a>(mut input: ResolvedInputs<'ctx, 'a>) -> anyhow::Result<Option<Resolved<'a>>> {
    let session = input.opts.replan.clone();
    let key = session.as_deref().and_then(|_| key(&input));
    if let Some((session, key)) = session.as_deref().zip(key)
        && let Some(bytes) = session.probe_plan("archive-closure", key)
        && let Ok(record) = serde_json::from_slice::<Record>(&bytes)
    {
        let valid_sources = record.objects.iter().all(|state| match state.source {
            Source::Eager(index) => input
                .objects
                .get(index)
                .is_some_and(|object| matches(state, object)),
            Source::Member(index) => input.lazy.get(index).is_some(),
        });
        let references =
            record
                .definitions
                .iter()
                .map(|(_, r)| *r)
                .chain(record.variants.values().flat_map(|v| {
                    std::iter::once(v.selected).chain(
                        v.stubs
                            .iter()
                            .flat_map(|(r, refs)| std::iter::once(*r).chain(refs.iter().copied())),
                    )
                }));
        if valid_sources
            && record.active.len() == record.objects.len()
            && references.clone().all(|r| r.0 < record.objects.len())
        {
            let mut members = Vec::with_capacity(record.objects.len());
            for state in &record.objects {
                members.push(match state.source {
                    Source::Eager(_) => None,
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
                Source::Member(_) => members[index].as_ref().unwrap(),
            };
            if record
                .objects
                .iter()
                .enumerate()
                .all(|(index, state)| matches(state, object_at(index)))
                && references
                    .clone()
                    .all(|r| r.1 < object_at(r.0).symbols.len())
            {
                let mut seen = std::collections::BTreeSet::new();
                let unique = record.objects.iter().all(|state| match state.source {
                    Source::Eager(index) => seen.insert(index),
                    Source::Member(_) => true,
                });
                if unique {
                    let mut eager: Vec<_> = std::mem::take(&mut input.objects)
                        .into_iter()
                        .map(Some)
                        .collect();
                    let objects: Vec<_> = record
                        .objects
                        .iter()
                        .enumerate()
                        .map(|(index, state)| {
                            let mut object = match state.source {
                                Source::Eager(i) => eager[i].take().unwrap(),
                                Source::Member(_) => {
                                    let object = members[index].take().unwrap();
                                    bald_wasm_reports::reports::parsed(input.opts, &object);
                                    object
                                }
                            };
                            apply(state, &mut object);
                            object
                        })
                        .collect();
                    let mut definitions = Definitions::new();
                    for (name, reference) in record.definitions {
                        let name = input.storage.retain(name);
                        definitions.insert(name.as_str(), reference);
                    }
                    session.accept_plan("archive-closure", key, bytes);
                    input.timer.phase("wasm-archive-reuse");
                    return Ok(Some(Resolved {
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
    let eager: Vec<_> = input
        .objects
        .iter()
        .map(|o| (o.name.clone(), o.file.as_ptr() as usize, o.file.len()))
        .collect();
    let lazy: Vec<_> = input
        .lazy
        .iter()
        .map(|m| (m.name.to_owned(), m.bytes.as_ptr() as usize, m.bytes.len()))
        .collect();
    let result = bald_wasm_archive_resolve::archive_resolve::run(input)?;
    if let Some((session, key)) = session.as_deref().zip(key)
        && let Some(result) = &result
    {
        let mut used = std::collections::BTreeSet::new();
        let states: Option<Vec<_>> = result
            .objects
            .iter()
            .map(|o| {
                let matches = |(name, ptr, len): &(String, usize, usize)| {
                    *name == o.name && *ptr == o.file.as_ptr() as usize && *len == o.file.len()
                };
                let source = if let Some((index, _)) = eager
                    .iter()
                    .enumerate()
                    .find(|(index, source)| !used.contains(index) && matches(source))
                {
                    used.insert(index);
                    Source::Eager(index)
                } else {
                    Source::Member(lazy.iter().position(matches)?)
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
                    session.record(key, &bytes);
                }
            }
        }
    }
    Ok(result)
}
