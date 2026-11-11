//! Sparse GNU symbol history across the post-plugin library reload.
use bald_dynamic::SharedObject;
use bald_input_types::RawInput;
use bald_lto_abi::{CommonBinding, CommonProvider, IrFacts, LDPK_COMMON, LDPK_DEF, LDPK_WEAKDEF};
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::FxHashSet;

pub fn record_shared<'a>(native: &mut NativeSymbols<'a>, dso: &SharedObject<'a>) {
    native.dynamic.extend(dso.defs.iter().map(|(&name, symbol)| {
        if !native.lld && dso.displaces_common(symbol) {
            native.dynamic_commons.insert(name);
        }
        name
    }));
}

/// Called only for GNU LTO, after original binding and visibility decisions.
pub fn preserve<'link: 'names, 'names>(
    inputs: &mut [RawInput<'link>],
    positions: &[usize],
    claimed: &[ClaimedFile<'_>],
    references: &[&[u8]],
    native: &mut NativeSymbols<'names>,
    facts: &mut Option<Box<IrFacts>>,
) {
    // Weak IR definitions already satisfied native references on the first
    // scan. Codegen must not turn those uses into new strong archive demand.
    for symbol in claimed.iter().filter(|file| !file.probed).flat_map(|file| &file.symbols) {
        if symbol.kind == LDPK_WEAKDEF {
            facts.get_or_insert_with(Default::default).definitions.push((symbol.name.clone(), symbol.visibility));
        }
    }
    let first = claimed.iter().filter(|file| !file.probed).map(|file| file.position.index).min().unwrap_or(usize::MAX);
    if !inputs.iter().enumerate().any(|(index, input)| positions[index] > first && matches!(input, RawInput::Dso(_))) {
        return;
    }
    let mut commons: FxHashSet<_> = native.common_definitions().collect();
    if !commons.is_empty() {
        for symbol in claimed.iter().flat_map(|file| &file.symbols) {
            if matches!(symbol.kind, LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON) {
                commons.remove(symbol.name.as_slice());
            }
        }
    }
    let settled: FxHashSet<_> = native.common_bindings.iter().map(|binding| binding.name.clone()).collect();
    let mut bound = settled;
    // IR-only demand can retain a conditional DSO only after code generation.
    // Reuse each original reference's first provider for both that decision
    // and the reload barrier; no DSO definition table is copied or rescanned.
    let providers: Vec<_> = {
        let libraries: Vec<_> = inputs
            .iter()
            .enumerate()
            .filter_map(|(index, input)| if let RawInput::Dso(dso) = input { Some((index, &**dso)) } else { None })
            .collect();
        if libraries.iter().any(|(_, dso)| dso.common_checked && !dso.needed.is_empty()) {
            references
                .iter()
                .filter(|&&name| !native.defines(name, false))
                .filter_map(|&name| {
                    libraries.iter().find_map(|&(index, dso)| dso.definition(name).map(|_| (name, index)))
                })
                .collect()
        } else {
            Vec::new()
        }
    };
    let demanded: FxHashSet<_> = providers.iter().map(|&(_, index)| index).collect();
    let mut needed = FxHashSet::default();
    let mut duplicate = FxHashSet::default();
    for (index, input) in inputs.iter_mut().enumerate() {
        let RawInput::Dso(dso) = input else { continue };
        if positions[index] > first {
            if needed.contains(dso.soname.as_slice()) {
                duplicate.insert(index);
            }
            for &name in &commons {
                if !bound.contains(name)
                    && !native.local_references.contains(name)
                    && dso.definition(name).is_some_and(|symbol| dso.displaces_common(symbol))
                {
                    // Reload follows every original native COMMON. Keep this
                    // library even when its original as-needed read preceded it.
                    dso.as_needed = false;
                    bound.insert(name.to_vec());
                    native.common_bindings.push(CommonBinding {
                        name: name.to_vec(),
                        provider: CommonProvider::Dynamic { library: dso.name.clone() },
                    });
                }
            }
        }
        // Only a retained conditional input acquired its dependency during
        // the provisional read. Unconditional libraries keep their original
        // definitions; discarded as-needed inputs acquired no dependency.
        if dso.common_checked && (!dso.as_needed || demanded.contains(&index)) {
            needed.extend(dso.needed.iter().copied());
        }
    }
    if duplicate.is_empty() {
        return;
    }
    // Probe only original IR demand. A library already named by a preceding
    // DSO's DT_NEEDED is not read as a new definition during the reload.
    for (name, index) in providers {
        if duplicate.contains(&index) {
            let RawInput::Dso(library) = &inputs[index] else { unreachable!() };
            facts.get_or_insert_with(Default::default).reload_undefined.push((name.to_vec(), library.name.clone()));
        }
    }
    if let Some(facts) = facts {
        // These shared bindings are reopened, rather than settled original
        // IR references. Both native codegen and surviving IR demand may
        // now extract the archive provider skipped on the first read.
        let reopened: FxHashSet<_> = facts.reload_undefined.iter().map(|(name, _)| name.as_slice()).collect();
        facts.shared_definitions.retain(|name| !reopened.contains(name.as_slice()));
    }
}
