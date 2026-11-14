//! Export callbacks of deferred libraries read after a genuine IR demand.
use bald_input_types::RawInput;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF};
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::{FxHashMap, FxHashSet};
type Order<'a, 'link> = (&'a [usize], Option<&'a [usize]>, &'a [ClaimedFile<'link>]);
pub fn references<'link: 'names, 'names>(
    inputs: &[RawInput<'link>],
    (positions, ranks, claimed): Order<'_, '_>,
    undefined: &[&[u8]],
    native: &mut NativeSymbols<'names>,
) {
    if (undefined.is_empty() && native.shared_references.is_empty())
        || !inputs.iter().any(|input| matches!(input, RawInput::Dso(dso) if dso.as_needed && !dso.refs.is_empty() && !dso.defs.is_empty()))
    {
        return;
    }
    let rank = |position: usize| ranks.map_or(position, |ranks| ranks[position]);
    let undefined: FxHashSet<_> = undefined.iter().copied().collect();
    let mut reads = FxHashMap::default();
    for file in claimed {
        for symbol in &file.symbols {
            let name = symbol.name.as_slice();
            if symbol.kind == LDPK_UNDEF
                && (undefined.contains(name) || (!file.probed && native.shared_references.contains_key(name)))
                && !native.defines(name, false)
                && !native.dynamic.contains(name)
            {
                let at = rank(file.position.index);
                let old = reads.entry(name).or_insert(at);
                *old = (*old).min(at);
            }
        }
    }
    if reads.is_empty() {
        return;
    }
    let defaults: FxHashMap<_, _> = reads
        .iter()
        .filter_map(|(&name, &at)| {
            if !undefined.contains(name) {
                return None;
            }
            let split = name.windows(2).position(|part| part == b"@@")?;
            Some(((&name[..split], &name[split + 2..]), at))
        })
        .collect();
    let mut callbacks = FxHashSet::default();
    for (index, input) in inputs.iter().enumerate() {
        let RawInput::Dso(dso) = input else { continue };
        if !dso.as_needed || dso.refs.is_empty() {
            continue;
        }
        let at = rank(positions[index]);
        let demanded = if reads.len() <= dso.defs.len() {
            reads.iter().any(|(&name, &read)| read < at && undefined.contains(name) && dso.definition(name).is_some())
        } else {
            dso.defs.iter().any(|(&name, symbol)| {
                reads.get(name).is_some_and(|&read| read < at && undefined.contains(name))
                    || symbol
                        .version
                        .is_some_and(|version| defaults.get(&(name, version)).is_some_and(|&read| read < at))
            })
        };
        callbacks.extend(dso.refs.iter().filter_map(|reference| {
            (reference.kind != bald_dynamic::DsoRefKind::Needed
                && (demanded || reads.get(reference.name).is_some_and(|&read| read < at)))
            .then_some(reference.name)
        }));
    }
    if callbacks.is_empty() {
        return;
    }
    // Store only callback names, not the potentially much larger IR definition
    // table. Shared references request IRONLY_EXP, leaving COMDAT omission legal.
    for symbol in claimed.iter().flat_map(|file| &file.symbols) {
        if matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON)
            && let Some(&name) = callbacks.get(symbol.name.as_slice())
        {
            native.dynamic.insert(name);
        }
    }
}
