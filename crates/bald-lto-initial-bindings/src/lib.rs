//! Keep GNU's initial IR provider when replaying generated native references.
use bald_input_types::RawInput;
use bald_lto_abi::LDPK_WEAKUNDEF;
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
    preserve_bindings(inputs, references, order, deferred, None);
}

/// Original regular references may already bind a retained versioned DSO
/// even when an unrelated IR file starts an earlier library rescan.
#[cold]
pub fn preserve_with_native_history<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
    deferred: &[usize],
    native: &NativeSymbols<'_>,
) {
    preserve_bindings(inputs, references, order, deferred, Some(native));
}

fn preserve_bindings<'link>(
    inputs: &mut [RawInput<'link>],
    references: &[&[u8]],
    order: Option<InitialOrder<'_, 'link>>,
    deferred: &[usize],
    native: Option<&NativeSymbols<'_>>,
) {
    if references.is_empty() && order.is_none() && native.is_none_or(|native| native.references.is_empty()) {
        return;
    }
    // Combining IR moves surviving references to an earlier insertion point.
    // Do not let them retroactively retain a DSO passed before their demand.
    // Backend-added calls may reopen only libraries in the eligible rescan.
    let mut original = None;
    let mut providers = Vec::new();
    let mut first_ir = None;
    let mut versioned = false;
    for (index, input) in inputs.iter_mut().enumerate() {
        match input {
            RawInput::Dso(dso) if dso.as_needed => {
                versioned |= dso.has_version_definitions;
                if let Some((positions, ranks, claimed)) = order {
                    let rank = |position: usize| ranks.map_or(position, |ranks| ranks[position]);
                    let first = first_ir.get_or_insert_with(|| {
                        claimed.iter().map(|file| rank(file.position.index)).min().unwrap_or(usize::MAX)
                    });
                    if rank(positions[index]) < *first {
                        dso.defs.map_mut().clear();
                        continue;
                    }
                }
                let original = original.get_or_insert_with(|| references.iter().copied().collect::<FxHashSet<_>>());
                let mut remove = |name: &[u8], _symbol: &bald_dso_definitions::DsoSym<'_>| {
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
                            dso.defs.map_mut().remove(name);
                        }
                    }
                } else {
                    dso.defs.map_mut().retain(|name, symbol| !remove(name, symbol));
                }
            }
            RawInput::Dso(dso) => {
                versioned |= dso.has_version_definitions;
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
    let mut native_only = FxHashSet::default();
    if let Some(native) = native.filter(|native| !native.references.is_empty())
        && versioned
    {
        let original: FxHashSet<_> = order
            .into_iter()
            .flat_map(|(_, _, claimed)| claimed.iter().flat_map(|file| &file.symbols))
            .map(|symbol| symbol.name.as_slice())
            .collect();
        native_only.extend(
            native
                .references
                .iter()
                .copied()
                .filter(|name| !name.contains(&b'@') && !original.contains(name) && !native.defines(name, false)),
        );
    }
    let mut references: FxHashSet<&[u8]> = references.iter().copied().filter(|name| !name.contains(&b'@')).collect();
    references.extend(native_only.iter().copied());
    if let Some((_, _, claimed)) = order {
        references.extend(
            claimed
                .iter()
                .flat_map(|file| &file.symbols)
                .filter(|symbol| symbol.kind == LDPK_WEAKUNDEF && !symbol.name.contains(&b'@'))
                .map(|symbol| symbol.name.as_slice()),
        );
    }
    let mut bound = FxHashMap::default();
    for dso in providers {
        if references.len() < dso.defs.len() {
            for &name in &references {
                if let Some(symbol) = dso.defs.get(name) {
                    bound.entry(name).or_insert(symbol.version);
                }
            }
        } else {
            for (&name, symbol) in &dso.defs {
                if references.contains(name) {
                    bound.entry(name).or_insert(symbol.version);
                }
            }
        }
    }
    if bound.is_empty() {
        return;
    }
    let displaced = |name: &[u8], symbol: &bald_dso_definitions::DsoSym<'_>, version: Option<&[u8]>| {
        !name.contains(&b'@')
            && if native_only.contains(name) {
                symbol.version.is_some() || version.is_some()
            } else {
                symbol.version.is_some() && (symbol.is_absolute() || symbol.version != version)
            }
    };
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
            // A matching version preserves section-backed providers; absolute
            // definitions still use the later provider's plain-name binding.
            if bound.len() < dso.defs.len() {
                for (&name, &version) in &bound {
                    if dso.defs.get(name).is_some_and(|symbol| displaced(name, symbol, version)) {
                        dso.defs.map_mut().remove(name);
                    }
                }
            } else {
                dso.defs
                    .map_mut()
                    .retain(|name, symbol| bound.get(name).is_none_or(|&version| !displaced(name, symbol, version)));
            }
        }
    }
}
