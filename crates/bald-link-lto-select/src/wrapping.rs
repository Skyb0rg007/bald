//! LLVMgold needs wrapping barriers only for originals it can optimize.
use bald_input_types::{LazySym, RawInput};
use rustc_hash::FxHashSet;

pub fn optimizer_names(raw: &[RawInput<'_>], configured: &[String], wrapped: &[String]) -> Vec<String> {
    if wrapped.is_empty() {
        return configured.to_vec();
    }
    let candidates: FxHashSet<&[u8]> = wrapped.iter().map(|name| name.as_bytes()).collect();
    let mut definitions = FxHashSet::default();
    for input in raw {
        let RawInput::Lto(input) = input else { continue };
        let Some(symbols) = input.syms else {
            // Opaque plugins still need the conservative callback contract.
            return configured.to_vec();
        };
        for symbol in symbols {
            if let LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) = symbol
                && candidates.contains(name)
            {
                definitions.insert(*name);
            }
        }
    }
    // LLVMgold also marks __wrap_original externally visible for every
    // callback name. Without an IR original that barrier merely roots a dead
    // wrapper and any __real_ calls inside it. Undefined originals and native
    // definitions already survive as relocations for the normal wrap rewrite.
    configured
        .iter()
        .filter(|name| !candidates.contains(name.as_bytes()) || definitions.contains(name.as_bytes()))
        .cloned()
        .collect()
}
