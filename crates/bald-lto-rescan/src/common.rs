//! GNU's plugin rescan can upgrade a COMMON that replaced an IR weak definition.
use bald_input_types::{GsymMeta, LazySym, RawInput};
use rustc_hash::FxHashSet;

pub fn needs_rescan(raw: &[RawInput<'_>], live: &[bool]) -> bool {
    let mut weak = None;
    for (unit, &selected) in raw.iter().zip(live) {
        let RawInput::Lto(unit) = unit else { continue };
        if !selected {
            continue;
        }
        for (index, symbol) in unit.syms.into_iter().flatten().enumerate() {
            if unit.has_object_only
                && !unit.meta.get(index).is_some_and(|meta| meta.flags & GsymMeta::PLUGIN_IR_SOURCE != 0)
            {
                continue;
            }
            match symbol {
                LazySym::Common(_) => return true,
                LazySym::Def(name) => {
                    weak.get_or_insert_with(FxHashSet::default).insert(*name);
                }
                LazySym::StrongDef(_) | LazySym::StrongUndef(_) | LazySym::WeakUndef(_) => {}
            }
        }
    }
    // All-strong IR links retain the existing single summary walk and no allocation.
    let Some(weak) = weak else { return false };
    raw.iter().zip(live).any(|(unit, &selected)| {
        if !selected {
            return false;
        }
        match unit {
            RawInput::Object(object) => object.symbols[object.first_global..]
                .iter()
                .any(|symbol| symbol.is_common() && weak.contains(object.sym_name(symbol))),
            RawInput::Member(member) => {
                member.syms.iter().any(|symbol| matches!(symbol, LazySym::Common(name) if weak.contains(name)))
            }
            RawInput::Lto(unit) if unit.has_object_only => {
                unit.syms.into_iter().flatten().enumerate().any(|(i, symbol)| {
                    matches!(symbol, LazySym::Common(name) if weak.contains(name))
                        && unit.meta.get(i).is_some_and(|meta| meta.flags & GsymMeta::PLUGIN_IR_SOURCE == 0)
                })
            }
            RawInput::Dso(_) | RawInput::Lto(_) => false,
        }
    })
}
