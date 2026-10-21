//! Preserve the resolver's actual global provider before walking alias edges.
use crate::{Inputs, name_key};
use bald_pe_incr_roots::Action;
enum Direct {
    Provider(u128),
    Fixed,
    Unknown,
}
fn direct(inputs: &Inputs<'_, '_>, name: &[u8]) -> Option<Direct> {
    if inputs.weak.is_some_and(|weak| {
        weak.managed.contains(&name_key(name)) && !weak.strong.contains(&name_key(name))
    }) {
        return Some(Direct::Provider(name_key(name)));
    }
    if let Some(def) = inputs.definitions.get(name) {
        if inputs.weak.is_some()
            && (inputs.prepared.coff_weak_by_source.contains_key(name)
                || inputs.prepared.alternate_by_source.contains_key(name))
            && def.source().is_some_and(|(oi, si)| {
                inputs.objects[oi].symbol_name(&inputs.objects[oi].symbols[si]) != name
            })
        {
            return None;
        }
        let provider = if let Some((owner, index)) = def.source() {
            let object = inputs.objects.get(owner)?;
            let symbol = object.symbols.get(index)?;
            if symbol.storage_class != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL {
                return Some(Direct::Unknown);
            }
            let provider = object.symbol_name(symbol);
            if !inputs
                .definitions
                .get(provider)
                .is_some_and(|p| p.source() == def.source())
            {
                return Some(Direct::Unknown);
            }
            provider
        } else {
            name
        };
        return Some(Direct::Provider(name_key(provider)));
    }
    if inputs.absolutes.contains_key(name) {
        if let Some(weak) = inputs.weak {
            let key = name_key(name);
            if !weak.absolutes.contains(&key)
                && !weak.managed.contains(&key)
                && (inputs.prepared.coff_weak_by_source.contains_key(name)
                    || inputs.prepared.alternate_by_source.contains_key(name))
            {
                return None;
            }
        }
        return Some(Direct::Provider(name_key(name)));
    }
    if matches!(name, b"__ImageBase" | b"___ImageBase" | b"__image_base__") {
        return Some(Direct::Fixed);
    }
    if let Ok(text) = std::str::from_utf8(name)
        && (inputs.import_thunks.contains_key(text)
            || text
                .strip_prefix("__imp_")
                .is_some_and(|n| inputs.import_slots.contains_key(n)))
    {
        return Some(Direct::Provider(name_key(name)));
    }
    None
}
pub fn action(inputs: &Inputs<'_, '_>, from: &[u8]) -> Action {
    let p = inputs.prepared;
    let mut name = from;
    for _ in 0..=p.coff_weak_by_source.len() + p.alternate_by_source.len() {
        if let Some(direct) = direct(inputs, name) {
            return match direct {
                Direct::Provider(key) if key == name_key(from) => Action::Selection,
                Direct::Provider(key) => Action::Alias(key),
                Direct::Fixed => Action::Selection,
                Direct::Unknown => Action::Unknown,
            };
        }
        match p
            .coff_weak_by_source
            .get(name)
            .or_else(|| p.alternate_by_source.get(name))
        {
            Some(&next) => name = next,
            None => return Action::Conditional,
        }
    }
    Action::Unknown
}
