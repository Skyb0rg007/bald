//! LLVMgold wrapping barriers and post-codegen reference identities.
use bald_input_types::RawInput;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, PluginSym};
use bald_script_name::Name;
use rustc_hash::{FxHashMap, FxHashSet};

/// Preserve only configured strong IR bindings, once per wrapped name.
/// Inspect only selected modules, before codegen can weaken their symbols.
pub fn strong_definitions<'a>(symbols: impl Iterator<Item = &'a PluginSym>, wrap: &[String]) -> Vec<Vec<u8>> {
    if wrap.is_empty() {
        return Vec::new();
    }
    let mut pending: FxHashSet<&[u8]> = wrap.iter().map(|name| name.as_bytes()).collect();
    symbols
        .filter(|symbol| matches!(symbol.kind, LDPK_DEF | LDPK_COMMON) && pending.remove(symbol.name.as_slice()))
        .map(|symbol| symbol.name.clone())
        .collect()
}

pub fn optimizer_names(raw: &[RawInput<'_>], configured: &[String], wrapped: &[String]) -> Vec<String> {
    if wrapped.is_empty() {
        return configured.to_vec();
    }
    let candidates: FxHashSet<&[u8]> = wrapped.iter().map(|name| name.as_bytes()).collect();
    let mut originals = FxHashSet::default();
    for input in raw {
        let RawInput::Lto(input) = input else { continue };
        let Some(symbols) = input.syms else {
            // Opaque plugins still need the conservative callback contract.
            return configured.to_vec();
        };
        for symbol in symbols {
            if candidates.contains(symbol.name()) {
                originals.insert(symbol.name());
            }
        }
    }
    // LLVMgold also marks __wrap_original externally visible for every
    // callback name. Without an IR original that barrier merely roots a dead
    // wrapper and any __real_ calls inside it. An undefined original still
    // needs that barrier: its wrapper may be defined in the referencing IR
    // module, where otherwise LLVM could delete it before native wrapping.
    configured
        .iter()
        .filter(|name| !candidates.contains(name.as_bytes()) || originals.contains(name.as_bytes()))
        .cloned()
        .collect()
}

/// Final surviving-IR diagnostic names use the same renames as LLD's native
/// references. Keep the original provenance unchanged until codegen finishes.
pub fn undefined(names: Vec<&[u8]>, wrap: &[String], lld: bool) -> Vec<Name> {
    if !lld || wrap.is_empty() {
        return names.into_iter().map(Into::into).collect();
    }
    let mut renamed = FxHashMap::default();
    for name in wrap {
        renamed.insert(name.as_bytes().to_vec(), Name::from(format!("__wrap_{name}")));
        renamed.insert(format!("__real_{name}").into_bytes(), Name::from(name.as_str()));
    }
    names.into_iter().map(|name| renamed.get(name).cloned().unwrap_or_else(|| name.into())).collect()
}
