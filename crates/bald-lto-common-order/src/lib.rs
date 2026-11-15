//! Sparse original GNU COMMON/weak history across plugin code generation.
use bald_dynamic::SharedObject;
use bald_input_types::RawInput;
use bald_lto_abi::{CommonBinding, CommonProvider, LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, RANK_COMMON, RANK_STRONG, Winner, lookup_name};
use rustc_hash::{FxHashMap, FxHashSet};

/// Deferred DSOs preserve IR visibility; only an earlier COMMON binds their initialized data.
#[cold]
pub fn preserve_definitions<'link: 'names, 'names>(
    inputs: &[RawInput<'link>],
    positions: &[usize],
    ranks: Option<&[usize]>,
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    let chronology = !native.common_history.is_empty();
    let libraries: Vec<_> = inputs
        .iter()
        .enumerate()
        .filter_map(|(index, input)| match input {
            RawInput::Dso(dso) if !dso.defs.is_empty() && (dso.as_needed || chronology) => {
                Some((ranks.map_or(positions[index], |ranks| ranks[positions[index]]), &**dso))
            }
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
        })
        .collect();
    if libraries.is_empty() {
        return;
    }
    if !libraries.iter().any(|(_, dso)| dso.as_needed) {
        settle(&libraries, claimed, native, ranks);
        return;
    }
    let mut retained = FxHashSet::default();
    for (file, symbol, ordinary) in claimed
        .iter()
        .flat_map(|file| {
            file.symbols.iter().map(move |symbol| {
                (
                    ranks.map_or(file.position.index, |ranks| ranks[file.position.index]),
                    symbol,
                    !file.probed && !file.excluded,
                )
            })
        })
        .filter(|(_, symbol, _)| {
            matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON) && !matches!(symbol.visibility, 1 | 2)
        })
    {
        let referenced = native.references.contains(symbol.name.as_slice());
        if referenced && symbol.kind != LDPK_COMMON {
            continue;
        }
        for &(library, definitions) in &libraries {
            if !definitions.as_needed {
                continue;
            }
            if let Some((&name, definition)) = definitions.defs.get_key_value(symbol.name.as_slice()) {
                // Discarded DSOs are absent from prepare's retained table.
                // Preserve original COMMON order before codegen moves it.
                if ordinary && symbol.kind == LDPK_COMMON {
                    native.common_history.entry(name).or_default();
                }
                if referenced {
                    break;
                }
                // An unneeded regular provider has not displaced an IR weak
                // body. Absolute aliases retain their separate GNU policy.
                if !native.lld
                    && !definition.is_absolute()
                    && (symbol.kind == LDPK_WEAKDEF || symbol.kind == LDPK_COMMON && definition.weak)
                {
                    continue;
                }
                if !native.lld
                    && symbol.kind == LDPK_COMMON
                    && file < library
                    && definitions.displaces_common(definition)
                {
                    native.dynamic_commons.insert(name);
                }
                retained.insert(name);
                break;
            }
        }
    }
    if !retained.is_empty() {
        for symbol in claimed.iter().flat_map(|file| &file.symbols).filter(|symbol| matches!(symbol.visibility, 1 | 2))
        {
            retained.remove(symbol.name.as_slice());
        }
        native.dynamic.extend(retained);
    }
    settle(&libraries, claimed, native, ranks);
}

/// Prime only names already present in the retained DSO table, before the
/// existing native-symbol pass. Ordinary IR/native links allocate no history.
pub fn prepare(claimed: &[ClaimedFile<'_>], native: &mut NativeSymbols<'_>) {
    if native.lld || native.dynamic.is_empty() {
        return;
    }
    for symbol in claimed.iter().filter(|file| !file.probed && !file.excluded).flat_map(|file| &file.symbols) {
        if matches!(symbol.kind, LDPK_COMMON | LDPK_WEAKDEF)
            && (symbol.visibility == 0 || symbol.kind == LDPK_WEAKDEF)
            && !symbol.has_comdat
            && let Some(&name) = native.dynamic.get(lookup_name(&symbol.name, false))
        {
            native.common_history.entry(name).or_default();
        }
    }
}

#[derive(Clone, Copy)]
enum Source {
    Native(usize),
    Ir(usize, usize),
}
#[derive(Clone, Copy)]
enum Event {
    Weak(Source, bool),
    Common(Source, u64),
    Shared(usize),
}
#[derive(Clone, Copy)]
enum State {
    Empty,
    Weak(Source),
    Common(Source, u64),
    CopyCommon(Source, u64),
    SharedCommon(Source, u64, usize),
    Shared(usize),
}

fn settle<'link: 'names, 'names>(
    libraries: &[(usize, &SharedObject<'link>)],
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
    ranks: Option<&[usize]>,
) {
    let histories = std::mem::take(&mut native.common_history);
    if histories.is_empty() {
        return;
    }
    let mut ignored = FxHashSet::default();
    let mut events: FxHashMap<_, Vec<(usize, Event)>> = histories
        .into_iter()
        .map(|(name, definitions)| {
            let mut rows = Vec::with_capacity(definitions.len() + 2);
            for definition in definitions {
                if definition.rank == RANK_STRONG
                    || definition.local
                    || ranks.is_none() && definition.position.extracted != 0
                {
                    ignored.insert(name);
                }
                let source = Source::Native(definition.file.as_ptr() as usize);
                let event =
                    if definition.rank == RANK_COMMON { Event::Common(source, 0) } else { Event::Weak(source, false) };
                rows.push((ranks.map_or(definition.position.index, |ranks| ranks[definition.position.index]), event));
            }
            (name, rows)
        })
        .collect();
    for (claim, file) in claimed.iter().enumerate().filter(|(_, file)| !file.probed) {
        for (index, symbol) in file.symbols.iter().enumerate() {
            let name = lookup_name(&symbol.name, false);
            let Some(rows) = events.get_mut(name) else { continue };
            if file.excluded
                || (symbol.visibility != 0
                    && (symbol.kind != LDPK_WEAKDEF
                        || !libraries.iter().any(|(_, dso)| {
                            dso.definition(name)
                                .is_some_and(|symbol| dso.enlarges_common(symbol) && !dso.displaces_common(symbol))
                        })))
                || symbol.has_comdat
                || ranks.is_none() && file.position.extracted != 0
                || symbol.kind == LDPK_DEF
            {
                ignored.insert(name);
            }
            let source = Source::Ir(claim, index);
            if symbol.kind == LDPK_COMMON {
                rows.push((
                    ranks.map_or(file.position.index, |ranks| ranks[file.position.index]),
                    Event::Common(source, symbol.size),
                ));
            } else if symbol.kind == LDPK_WEAKDEF {
                rows.push((
                    ranks.map_or(file.position.index, |ranks| ranks[file.position.index]),
                    Event::Weak(source, symbol.visibility != 0),
                ));
            }
        }
    }
    for (name, mut rows) in events {
        if native.common_winners.get(name) == Some(&Winner::Dynamic)
            || ignored.contains(name)
            || native.local_references.contains(name)
            || !rows.iter().any(|(_, event)| matches!(event, Event::Common(..)))
        {
            continue;
        }
        for (library, &(position, dso)) in libraries.iter().enumerate() {
            if !dso.as_needed && dso.definition(name).is_some() {
                rows.push((position, Event::Shared(library)));
            }
        }
        rows.sort_by_key(|&(position, _)| position);
        let Some(state) = replay(name, &rows, libraries, claimed) else { continue };
        let (winner, provider) = match state {
            State::Empty | State::CopyCommon(..) => continue,
            State::Common(source, _) => (winner(source), CommonProvider::Common),
            State::SharedCommon(source, _, library) => {
                (winner(source), CommonProvider::Dynamic { library: libraries[library].1.name.clone() })
            }
            State::Weak(source) => (
                winner(source),
                match source {
                    Source::Ir(..) => CommonProvider::IrWeak,
                    Source::Native(file) => CommonProvider::NativeWeak { file },
                },
            ),
            State::Shared(library) => {
                let dso = libraries[library].1;
                // GNU keeps the IR COMMON prevailing when an earlier weak DSO
                // supplies it. Its emitted declaration preserves copy size/alignment.
                let common = dso.definition(name).filter(|symbol| symbol.weak).and_then(|_| {
                    rows.iter()
                        .filter_map(|&(_, event)| match event {
                            Event::Common(source @ Source::Ir(..), size) => Some((source, size)),
                            Event::Weak(..) | Event::Common(..) | Event::Shared(_) => None,
                        })
                        .max_by_key(|&(_, size)| size)
                });
                (
                    common.map_or(Winner::Dynamic, |(source, _)| winner(source)),
                    CommonProvider::Dynamic { library: dso.name.clone() },
                )
            }
        };
        native.common_winners.insert(name, winner);
        native.common_bindings.push(CommonBinding { name: name.to_vec(), provider });
    }
}

fn winner(source: Source) -> Winner {
    match source {
        Source::Native(_) => Winner::Native,
        Source::Ir(claim, index) => Winner::Ir(claim, index),
    }
}

fn replay(
    name: &[u8],
    rows: &[(usize, Event)],
    libraries: &[(usize, &SharedObject<'_>)],
    claimed: &[ClaimedFile<'_>],
) -> Option<State> {
    let mut state = State::Empty;
    for &(_, event) in rows {
        state = match (state, event) {
            (State::Empty | State::Shared(_), Event::Weak(source, _))
            | (State::CopyCommon(..), Event::Weak(source, true)) => State::Weak(source),
            (State::SharedCommon(source, size, _), Event::Weak(Source::Native(_), _)) => State::Common(source, size),
            (State::SharedCommon(..), Event::Weak(Source::Ir(..), _)) => state,
            (State::Weak(_), Event::Weak(..))
            | (State::Common(..), Event::Weak(..))
            | (State::CopyCommon(..), Event::Weak(_, false)) => state,
            (State::Common(source, size), Event::Common(next, next_size)) => {
                let preferred =
                    matches!(next, Source::Ir(..)) && (matches!(source, Source::Native(_)) || next_size > size);
                State::Common(if preferred { next } else { source }, size.max(next_size))
            }
            (State::Empty | State::Weak(_), Event::Common(source, size)) => State::Common(source, size),
            (State::CopyCommon(source, size), Event::Common(next, next_size)) => {
                let preferred =
                    matches!(next, Source::Ir(..)) && (matches!(source, Source::Native(_)) || next_size > size);
                State::CopyCommon(if preferred { next } else { source }, size.max(next_size))
            }
            (State::SharedCommon(source, size, library), Event::Common(next, next_size)) => {
                let preferred =
                    matches!(next, Source::Ir(..)) && (matches!(source, Source::Native(_)) || next_size > size);
                State::SharedCommon(if preferred { next } else { source }, size.max(next_size), library)
            }
            (State::Shared(library), Event::Common(source, size)) => {
                let dso = libraries[library].1;
                let symbol = dso.definition(name)?;
                // A later hidden weak can replace storage inherited from BSS.
                // Otherwise leave copy-site and enlargement policy to native replay.
                if symbol.weak
                    && symbol.is_absolute()
                    && matches!(source, Source::Ir(claim, _) if claimed[claim].position.extracted == 0)
                {
                    // Absolute aliases do not supply initialized storage.
                    // Real weak data retains its original provider below;
                    // native replay decides whether generated accesses need COPY.
                    State::Common(source, size)
                } else if dso.enlarges_common(symbol) && !dso.displaces_common(symbol) {
                    State::CopyCommon(source, size)
                } else if !dso.displaces_common(symbol) && !(symbol.weak && matches!(source, Source::Ir(..))) {
                    return None;
                } else if symbol.weak && matches!(source, Source::Ir(..)) {
                    // Preserve COMMON precedence while remembering the original
                    // weak data provider for generated COPY/PIC access policy.
                    State::SharedCommon(source, size, library)
                } else {
                    state
                }
            }
            (State::Empty, Event::Shared(library)) => State::Shared(library),
            (State::Common(..), Event::Shared(library)) => {
                let dso = libraries[library].1;
                let symbol = dso.definition(name)?;
                if dso.displaces_common(symbol) {
                    State::Shared(library)
                } else if dso.enlarges_common(symbol) {
                    return None;
                } else {
                    state
                }
            }
            (State::Weak(_) | State::Shared(_) | State::CopyCommon(..) | State::SharedCommon(..), Event::Shared(_)) => {
                state
            }
        };
    }
    Some(state)
}
