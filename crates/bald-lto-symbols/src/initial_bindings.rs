//! Keep GNU's initial IR provider when replaying generated native references.
use bald_input_types::RawInput;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF};
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::{FxHashMap, FxHashSet};

pub type InitialOrder<'a, 'link> = (&'a [usize], Option<&'a [usize]>, &'a [ClaimedFile<'link>]);

#[cold]
pub fn preserve(inputs: &mut [RawInput<'_>], references: &[&[u8]]) {
    preserve_at(inputs, references, None);
}

/// Input positions distinguish a pending default alias read after IR from
/// an earlier DSO that codegen must not reopen retroactively.
#[cold]
pub fn preserve_at<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
) {
    preserve_with_history(inputs, references, order, &[]);
}

/// Retention after a DSO's original read does not restore its displaced aliases.
#[cold]
pub fn preserve_with_history<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
    deferred: &[usize],
) {
    if references.is_empty() && order.is_none() {
        return;
    }
    // Combining IR moves surviving references to an earlier insertion point.
    // Do not let them retroactively retain a DSO passed before their demand.
    // Backend-added calls are absent from `references` and keep their rescan.
    let mut original = None;
    let mut providers = Vec::new();
    let mut first_ir = None;
    for (index, input) in inputs.iter_mut().enumerate() {
        match input {
            RawInput::Dso(dso) if dso.as_needed => {
                let original = original.get_or_insert_with(|| references.iter().copied().collect::<FxHashSet<_>>());
                let mut remove = |name: &[u8], _symbol: &bald_dynamic::DsoSym<'_>| {
                    if !original.contains(name) {
                        return false;
                    }
                    if let Some((positions, ranks, claimed)) = order {
                        let rank = |position: usize| ranks.map_or(position, |ranks| ranks[position]);
                        let first = first_ir.get_or_insert_with(|| {
                            claimed.iter().map(|file| rank(file.position.index)).min().unwrap_or(usize::MAX)
                        });
                        // The backend's insertion point, rather than this name's
                        // first IR referrer, starts GNU's eligible library rescan.
                        if *first < rank(positions[index]) {
                            return false;
                        }
                    }
                    true
                };
                if original.len() < dso.defs.len() {
                    for &name in original.iter() {
                        if dso.defs.get(name).is_some_and(|symbol| remove(name, symbol)) {
                            dso.defs.remove(name);
                        }
                    }
                } else {
                    dso.defs.retain(|name, symbol| !remove(name, symbol));
                }
            }
            RawInput::Dso(dso) => {
                if order.is_none_or(|(positions, _, _)| !deferred.contains(&positions[index])) {
                    providers.push(&**dso);
                }
            }
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) => {}
        }
    }
    if providers.is_empty() {
        return;
    }
    let mut references: FxHashSet<&[u8]> = references.iter().copied().filter(|name| !name.contains(&b'@')).collect();
    if let Some((_, _, claimed)) = order {
        references.extend(
            claimed
                .iter()
                .flat_map(|file| &file.symbols)
                .filter(|symbol| symbol.kind == LDPK_WEAKUNDEF && !symbol.name.contains(&b'@'))
                .map(|symbol| symbol.name.as_slice()),
        );
    }
    let mut bound = FxHashSet::default();
    for dso in providers {
        if references.len() < dso.defs.len() {
            bound.extend(references.iter().copied().filter(|name| dso.defs.contains_key(*name)));
        } else {
            bound.extend(dso.defs.iter().filter_map(|(&name, _)| references.contains(name).then_some(name)));
        }
    }
    if bound.is_empty() {
        return;
    }
    for (index, input) in inputs.iter_mut().enumerate() {
        if let RawInput::Dso(dso) = input
            && (dso.as_needed || order.is_some_and(|(positions, _, _)| deferred.contains(&positions[index])))
        {
            // GNU's default-version indirect alias never acquired ref_ir_nonweak.
            // The plain provider already bound this IR reference; generated ELF
            // must not reopen an earlier discarded alias. Keep explicit version
            // keys and other symbols that can retain this DSO after codegen.
            // Native references before this DSO already made as_needed false;
            // later native references do not reopen a discarded GNU provider.
            if bound.len() < dso.defs.len() {
                for &name in &bound {
                    if dso.defs.get(name).is_some_and(|symbol| symbol.version.is_some()) {
                        dso.defs.remove(name);
                    }
                }
            } else {
                dso.defs
                    .retain(|name, symbol| symbol.version.is_none() || name.contains(&b'@') || !bound.contains(name));
            }
        }
    }
}

/// A deferred DSO may also define an interposing IR symbol. Make it visible
/// outside IR while letting the plugin omit discardable COMDAT copies, as for
/// a retained shared definition; regular native references still take priority.
#[cold]
pub fn preserve_definitions<'link: 'names, 'names>(
    inputs: &[RawInput<'link>],
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    let libraries: Vec<_> = inputs
        .iter()
        .filter_map(|input| match input {
            RawInput::Dso(dso) if dso.as_needed && !dso.defs.is_empty() => Some(&**dso),
            RawInput::Object(_) | RawInput::Lto(_) | RawInput::Member(_) | RawInput::Dso(_) => None,
        })
        .collect();
    if libraries.is_empty() {
        return;
    }
    let mut retained = FxHashSet::default();
    // Rejected libraries cannot preempt GNU COMMON or force its storage out of IR.
    // Providers retained at their original read already contributed their facts.
    for symbol in claimed.iter().flat_map(|file| &file.symbols).filter(|symbol| {
        (matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF) || native.lld && symbol.kind == LDPK_COMMON)
            && !matches!(symbol.visibility, 1 | 2)
    }) {
        if native.references.contains(symbol.name.as_slice()) {
            continue;
        }
        for definitions in &libraries {
            if let Some((&name, _)) = definitions.defs.get_key_value(symbol.name.as_slice()) {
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
}

/// Definitions shared by independent plugins must remain visible to native code.
pub fn cross_plugin<'link: 'names, 'names>(
    storage: &'link bald_input_storage::LinkStorage,
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    let definitions: FxHashMap<&[u8], usize> = claimed
        .iter()
        .flat_map(|file| {
            file.symbols
                .iter()
                .filter(|s| [LDPK_DEF, LDPK_WEAKDEF, LDPK_COMMON].contains(&s.kind))
                .map(move |symbol| (symbol.name.as_slice(), file.plugin))
        })
        .collect();
    for file in claimed {
        for symbol in &file.symbols {
            if definitions.get(symbol.name.as_slice()).is_some_and(|&owner| owner != file.plugin) {
                native.references.insert(storage.retain(symbol.name.clone()).as_slice());
            }
        }
    }
}
