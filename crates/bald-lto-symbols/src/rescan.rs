//! Weak references from already extracted native members on GNU's plugin rescan.
use bald_elf_types::STB_WEAK;
use bald_input_types::{LazySym, RawInput};
use rustc_hash::{FxHashMap, FxHashSet};

/// A weak undefined that acquired a later shared definition is a defined name
/// during the rescan. An earlier archive may supply that definition, just as
/// for a strong reference. Plain command-line weak references remain optional.
pub fn weak_member_references<'link>(inputs: &[RawInput<'link>]) -> Vec<&'link [u8]> {
    let mut weak = FxHashMap::default();
    for input in inputs {
        if let RawInput::Object(object) = input
            && object.origin.extraction_order() != 0
        {
            for symbol in &object.symbols[object.first_global..] {
                if symbol.is_undef() && symbol.binding() == STB_WEAK {
                    weak.entry(object.sym_name(symbol)).or_insert(object.origin.rank());
                }
            }
        }
    }
    if weak.is_empty() {
        return Vec::new();
    }
    let mut shared = FxHashSet::default();
    for input in inputs {
        if let RawInput::Dso(dso) = input {
            for (&name, &rank) in &weak {
                if dso.rank > rank && dso.definition(name).is_some() {
                    shared.insert(name);
                }
            }
        }
    }
    let mut wanted = FxHashSet::default();
    for input in inputs {
        if let RawInput::Member(member) = input
            && member.read_until.load(std::sync::atomic::Ordering::Relaxed) == u32::MAX
        {
            for symbol in member.syms {
                if let LazySym::StrongDef(name) | LazySym::Def(name) | LazySym::Common(name) = symbol
                    && shared.contains(name)
                    && weak.get(name).is_some_and(|&rank| member.rank <= rank)
                {
                    wanted.insert(*name);
                }
            }
        }
    }
    wanted.into_iter().collect()
}
