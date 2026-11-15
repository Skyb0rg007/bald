//! Sparse GNU symbol history across the post-plugin library reload.
use bald_dynamic::SharedObject;
use bald_elf_types::STB_WEAK;
use bald_input_types::RawInput;
use bald_lto_abi::{
    CommonBinding, CommonProvider, IrFacts, LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF,
};
use bald_lto_resolution::{ClaimedFile, NativeSymbols, Winner, lookup_name};
use rustc_hash::{FxHashMap, FxHashSet};

pub fn record_shared<'a>(native: &mut NativeSymbols<'a>, dso: &SharedObject<'a>) {
    native.dynamic.extend(dso.defs.iter().map(|(&name, symbol)| {
        if !native.lld && dso.displaces_common(symbol) {
            native.dynamic_commons.insert(name);
        }
        name
    }));
}

/// Probe only a claimed COMMON name, never the libraries' symbol tables.
fn common_root<'a>(
    libraries: &[(usize, &SharedObject<'_>)],
    name: &[u8],
    at: usize,
    plan: Option<&bald_resolve_extract_types::expressions::Plan>,
    claimed: &'a [ClaimedFile<'_>],
    weak_references: &mut Option<FxHashMap<&'a [u8], usize>>,
) -> bool {
    plan.is_some_and(|plan| plan.provides.iter().any(|value| !value.unconditional && value.name.as_bytes() == name))
        || libraries.iter().any(|&(position, dso)| {
            if position >= at {
                return false;
            }
            let Some(definition) = dso.definition(name) else {
                return false;
            };
            if definition.weak {
                return true;
            }
            if !dso.as_needed {
                return false;
            }
            // A weak IR reference can acquire ordinary COMMON demand at
            // codegen. Preserve the intervening conditional provider. Build
            // this sparse index only after finding an actual COMMON/DSO collision.
            let references = weak_references.get_or_insert_with(|| {
                let mut references = FxHashMap::default();
                for file in claimed.iter().filter(|file| !file.probed) {
                    for symbol in &file.symbols {
                        if symbol.kind == LDPK_WEAKUNDEF && symbol.visibility == 0 {
                            let first =
                                references.entry(lookup_name(&symbol.name, false)).or_insert(file.position.index);
                            *first = (*first).min(file.position.index);
                        }
                    }
                }
                references
            });
            references.get(name).is_some_and(|&reference| reference < position)
        })
}

/// COMMON can reload an earlier library only after replacing an
/// original IR weak definition. Preserve that exceptional read before the
/// ordinary earlier-library barrier removes its definitions.
pub fn reopen_commons<'link: 'names, 'names>(
    inputs: &mut [RawInput<'link>],
    positions: &[usize],
    claimed: &[ClaimedFile<'_>],
    native: &mut NativeSymbols<'names>,
) {
    if !inputs.iter().any(|input| matches!(input, RawInput::Dso(_)))
        || !(claimed.iter().filter(|file| !file.probed).flat_map(|file| &file.symbols).any(|s| s.kind == LDPK_COMMON)
            || native.common_definitions().next().is_some())
    {
        return;
    }
    let mut weak = FxHashMap::default();
    for file in claimed.iter().filter(|file| !file.probed && !file.excluded) {
        for symbol in &file.symbols {
            if symbol.kind == LDPK_WEAKDEF && symbol.visibility == 0 && !symbol.has_comdat {
                let position = weak.entry(lookup_name(&symbol.name, false)).or_insert(file.position.index);
                *position = (*position).min(file.position.index);
            }
        }
    }
    if weak.is_empty() {
        return;
    }
    let mut upgraded = FxHashSet::default();
    for file in claimed.iter().filter(|file| !file.probed && !file.excluded) {
        for symbol in &file.symbols {
            let name = lookup_name(&symbol.name, false);
            if symbol.kind == LDPK_COMMON
                && symbol.visibility == 0
                && !symbol.has_comdat
                && weak.get(name).is_some_and(|&position| position < file.position.index)
                && !native.defines(name, false)
            {
                upgraded.insert(name.to_vec());
            }
        }
    }
    if native.common_definitions().any(|name| weak.contains_key(name)) {
        for (index, input) in inputs.iter().enumerate() {
            let RawInput::Object(object) = input else {
                continue;
            };
            for symbol in &object.symbols[object.first_global..] {
                let name = lookup_name(object.sym_name(symbol), false);
                if symbol.is_common()
                    && symbol.st_other & 3 == 0
                    && weak.get(name).is_some_and(|&position| position < positions[index])
                    && !native.defines(name, false)
                {
                    upgraded.insert(name.to_vec());
                }
            }
        }
    }
    // A strong original IR definition settles the name before any reload.
    for symbol in claimed.iter().filter(|file| !file.probed).flat_map(|file| &file.symbols) {
        if symbol.kind == LDPK_DEF || symbol.visibility != 0 {
            upgraded.remove(lookup_name(&symbol.name, false));
        }
    }
    if upgraded.is_empty() {
        return;
    }
    for (index, input) in inputs.iter_mut().enumerate() {
        let RawInput::Dso(dso) = input else { continue };
        let names: Vec<_> = upgraded
            .iter()
            .filter(|name| {
                positions[index] < weak[name.as_slice()]
                    && !native.local_references.contains(name.as_slice())
                    && dso.definition(name).is_some_and(|symbol| dso.displaces_common(symbol))
            })
            .cloned()
            .collect();
        if !names.is_empty() {
            if dso.as_needed {
                dso.as_needed = false;
                record_shared(native, dso);
            }
            for name in names {
                upgraded.remove(&name);
                if let Some((&key, _)) = dso.defs.get_key_value(name.as_slice()) {
                    native.common_winners.insert(key, Winner::Dynamic);
                }
                native.common_bindings.retain(|binding| binding.name != name);
                native
                    .common_bindings
                    .push(CommonBinding { name, provider: CommonProvider::Dynamic { library: dso.name.clone() } });
            }
        }
    }
}

/// Reloaded DSOs can acquire demand from later regular objects even when a
/// later regular definition already supplies the name. Weak undefineds and
/// definitions read before the DSO do not create that demand.
fn retain_native(inputs: &mut [RawInput<'_>], positions: &[usize], first: usize, native: &NativeSymbols<'_>) {
    if native.references.is_empty()
        || !inputs
            .iter()
            .enumerate()
            .any(|(i, input)| positions[i] > first && matches!(input, RawInput::Dso(dso) if dso.as_needed))
    {
        return;
    }
    let mut names = FxHashMap::default();
    for (index, input) in inputs.iter().enumerate() {
        let RawInput::Object(object) = input else {
            continue;
        };
        for symbol in &object.symbols[object.first_global..] {
            let name = lookup_name(object.sym_name(symbol), false);
            if symbol.st_other & 3 != 0 || !native.references.contains(name) || !native.defines(name, false) {
                continue;
            }
            let row = names.entry(name.to_vec()).or_insert((usize::MAX, 0));
            if symbol.is_undef() {
                if symbol.binding() != STB_WEAK {
                    row.1 = row.1.max(positions[index]);
                }
            } else if !symbol.is_common() {
                row.0 = row.0.min(positions[index]);
            }
        }
    }
    for (index, input) in inputs.iter_mut().enumerate() {
        let RawInput::Dso(dso) = input else { continue };
        let position = positions[index];
        if dso.as_needed
            && position > first
            && names.iter().any(|(name, &(definition, reference))| {
                definition != usize::MAX
                    && definition > position
                    && reference > position
                    && dso.definition(name).is_some()
            })
        {
            dso.as_needed = false;
        }
    }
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
    preserve_with_roots(inputs, positions, claimed, references, std::iter::empty(), native, facts);
}

/// Command roots remain regular demand when their IR COMMON is eliminated.
pub fn preserve_with_roots<'link: 'names, 'names, 'roots>(
    inputs: &mut [RawInput<'link>],
    positions: &[usize],
    claimed: &[ClaimedFile<'_>],
    references: &[&[u8]],
    forced: impl IntoIterator<Item = &'roots [u8]>,
    native: &mut NativeSymbols<'names>,
    facts: &mut Option<Box<IrFacts>>,
) {
    preserve_with_plan(inputs, positions, claimed, references, forced, None, native, facts);
}

/// Script demand and a prior weak DSO keep a later strong COMMON provider.
#[expect(clippy::too_many_arguments)]
pub fn preserve_with_plan<'link: 'names, 'names, 'roots>(
    inputs: &mut [RawInput<'link>],
    positions: &[usize],
    claimed: &[ClaimedFile<'_>],
    references: &[&[u8]],
    forced: impl IntoIterator<Item = &'roots [u8]>,
    plan: Option<&bald_resolve_extract_types::expressions::Plan>,
    native: &mut NativeSymbols<'names>,
    facts: &mut Option<Box<IrFacts>>,
) {
    // Weak IR definitions already satisfied native references on the first
    // scan. Codegen must not turn those uses into new strong archive demand.
    let first = claimed.iter().filter(|file| !file.probed).map(|file| file.position.index).min().unwrap_or(usize::MAX);
    let settled_shared = facts.as_ref().is_some_and(|facts| !facts.shared_definitions.is_empty());
    let mut relocated: Option<FxHashMap<&[u8], usize>> = None;
    let mut common_roots = Vec::new();
    let mut libraries = None;
    let original_libraries = || {
        inputs
            .iter()
            .enumerate()
            .filter_map(
                |(index, input)| {
                    if let RawInput::Dso(dso) = input { Some((positions[index], &**dso)) } else { None }
                },
            )
            .collect::<Vec<_>>()
    };
    let mut weak_references = None;
    for file in claimed.iter().filter(|file| !file.probed) {
        for symbol in &file.symbols {
            if symbol.kind == LDPK_WEAKDEF {
                facts.get_or_insert_with(Default::default).definitions.push((symbol.name.clone(), symbol.visibility));
            } else if !file.excluded && symbol.kind == LDPK_COMMON && symbol.visibility == 0 && !symbol.has_comdat {
                let name = lookup_name(&symbol.name, false);
                // Gather DSO positions once, only if a public ordinary COMMON
                // needs the reload policy. Native archive catalogs can be large.
                let libraries = libraries.get_or_insert_with(&original_libraries);
                if common_root(libraries, name, file.position.index, plan, claimed, &mut weak_references) {
                    common_roots.push(name);
                }
            } else if settled_shared
                && !file.excluded
                && symbol.kind == LDPK_UNDEF
                && symbol.visibility == 0
                && file.position.index > first
                && native.dynamic.contains(lookup_name(&symbol.name, false))
            {
                let at = relocated
                    .get_or_insert_with(Default::default)
                    .entry(lookup_name(&symbol.name, false))
                    .or_insert(file.position.index);
                *at = (*at).min(file.position.index);
            }
        }
    }
    if let Some(relocated) = relocated
        && let Some(facts) = facts
    {
        let libraries = libraries.get_or_insert_with(original_libraries);
        // Codegen moves later IR demand to the first claimed input. Let the
        // existing lazy-table order reconsider only archives reached before
        // its later shared provider; no archive symbol table is scanned here.
        for name in &facts.shared_definitions {
            if let Some(&at) = relocated.get(name.as_slice())
                && let Some((position, dso)) =
                    libraries.iter().find(|(_, dso)| !dso.as_needed && dso.definition(name).is_some())
                && *position > at
            {
                facts.replayed_shared.push((name.clone(), dso.name.clone()));
            }
        }
    }
    drop(libraries);
    // Shorten the forced roots to the COMMON roots borrowed from `claimed`.
    for name in forced.into_iter().map(|name| -> &[u8] { name }).chain(common_roots) {
        if native.defines(name, false)
            || native.local_references.contains(name)
            || !claimed.iter().filter(|file| !file.probed && !file.excluded).any(|file| {
                file.symbols.iter().any(|symbol| {
                    symbol.kind == LDPK_COMMON && symbol.visibility == 0 && lookup_name(&symbol.name, false) == name
                })
            })
        {
            continue;
        }
        for (index, input) in inputs.iter_mut().enumerate() {
            let RawInput::Dso(dso) = input else { continue };
            if positions[index] <= first
                || !dso.definition(name).is_some_and(|symbol| !symbol.weak && dso.displaces_common(symbol))
            {
                continue;
            }
            dso.as_needed = false;
            record_shared(native, dso);
            if let Some((&name, _)) = dso.defs.get_key_value(name) {
                native.common_winners.insert(name, Winner::Dynamic);
            }
            native.common_bindings.retain(|binding| binding.name != name);
            native.common_bindings.push(CommonBinding {
                name: name.to_vec(),
                provider: CommonProvider::Dynamic { library: dso.name.clone() },
            });
            break;
        }
    }
    if !inputs.iter().enumerate().any(|(index, input)| positions[index] > first && matches!(input, RawInput::Dso(_))) {
        return;
    }
    retain_native(inputs, positions, first, native);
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
            let RawInput::Dso(library) = &mut inputs[index] else { unreachable!() };
            // First-read IR demand was provisional: after codegen, an actual
            // regular reference can retain this conditional library again.
            if library.common_checked {
                library.as_needed = true;
            }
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
