//! A GNU library reload sees regular references between ThinLTO backend objects.
use bald_elf_types::STB_WEAK;
use bald_input_types::RawInput;
use bald_lto_abi::LDPK_WEAKDEF;
use bald_lto_resolution::{ClaimedFile, NativeSymbols};
use rustc_hash::{FxHashMap, FxHashSet};
use std::ops::Range;

pub fn retain_shared(
    inputs: &mut [RawInput<'_>],
    generated: Range<usize>,
    (positions, claimed): (&[usize], &[ClaimedFile<'_>]),
    native: &NativeSymbols<'_>,
) {
    // Full LTO internalizes these same-module calls. Native providers and
    // libraries preceding the first claim retain their original read rules.
    if generated.len() < 2
        || !inputs[generated.end..].iter().any(|input| matches!(input, RawInput::Dso(dso) if dso.as_needed))
    {
        return;
    }
    let mut originals = FxHashMap::default();
    for file in claimed.iter().filter(|file| !file.probed && !file.excluded) {
        for symbol in file.symbols.iter().filter(|symbol| symbol.kind == LDPK_WEAKDEF && symbol.visibility == 0) {
            let position = originals.entry(symbol.name.as_slice()).or_insert(file.position.index);
            *position = (*position).min(file.position.index);
        }
    }
    if originals.is_empty() {
        return;
    }
    let mut weak = FxHashMap::default();
    for (index, input) in inputs[generated.clone()].iter().enumerate() {
        let RawInput::Object(object) = input else { continue };
        for symbol in &object.symbols[object.first_global..] {
            if !symbol.is_undef() && !symbol.is_common() && symbol.binding() == STB_WEAK && symbol.st_other & 3 == 0 {
                let name = object.sym_name(symbol);
                if !native.defines(name, false)
                    && let Some(&position) = originals.get(name)
                {
                    weak.entry(name).or_insert((index, position));
                }
            }
        }
    }
    if weak.is_empty() {
        return;
    }
    let mut regular = FxHashSet::default();
    for (index, input) in inputs[generated.clone()].iter().enumerate() {
        let RawInput::Object(object) = input else { continue };
        for symbol in &object.symbols[object.first_global..] {
            if symbol.is_undef() && symbol.binding() != STB_WEAK && symbol.st_other & 3 == 0 {
                let name = object.sym_name(symbol);
                if weak.get(name).is_some_and(|&(definition, _)| definition != index) {
                    regular.insert(name);
                }
            }
        }
    }
    if regular.is_empty() {
        return;
    }
    for (index, input) in inputs.iter_mut().enumerate().skip(generated.end) {
        let RawInput::Dso(dso) = input else { continue };
        let Some(&position) = positions.get(index - generated.len()) else { continue };
        if regular.iter().any(|&name| position < weak[name].1 && dso.definition(name).is_some()) {
            dso.as_needed = false;
            regular.retain(|&name| position >= weak[name].1 || dso.definition(name).is_none());
            if regular.is_empty() {
                break;
            }
        }
    }
}
