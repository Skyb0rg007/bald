//! Prehashed summary demand, with cold default-version aliases for IR.
use bald_input_name::{NameHashKeys, name_confirm};
use bald_input_types::{GsymMeta, LazySym};
use bald_resolve_demand_state::catalog::Names;
use bald_resolve_extract_types::demand::Kind as DemandKind;
use rustc_hash::FxHashMap;

pub fn scan<const PLUGIN: bool>(
    keys: &NameHashKeys,
    syms: &[LazySym<'_>],
    meta: &[GsymMeta],
    names: &Names,
    renames: &FxHashMap<(u64, usize), (u64, usize)>,
    hits: &mut Vec<(usize, DemandKind)>,
) {
    let mixed = PLUGIN && meta.first().is_some_and(|m| m.flags & GsymMeta::NATIVE_PLUGIN_SUMMARY != 0);
    for (meta, symbol) in meta.iter().zip(syms) {
        // IR default definitions settle their plain alias just like native
        // .symver definitions. Ordinary prehashed summaries do no name work.
        if PLUGIN
            && meta.flags & GsymMeta::DEFAULT_VERSION != 0
            && let Some(at) = symbol.name().windows(2).position(|pair| pair == b"@@")
            && let Some(slot) = names.find(name_confirm(keys, &symbol.name()[..at]), at)
            && let Some(kind) =
                bald_resolve_extract_types::demand::summary_kind::<PLUGIN>(symbol, meta.flags, mixed, names.track_weak)
        {
            hits.push((slot, kind));
        }
        let (confirm, len) = if !renames.is_empty() && matches!(symbol, LazySym::StrongUndef(_) | LazySym::WeakUndef(_))
        {
            renames.get(&(meta.c, meta.len as usize)).copied().unwrap_or((meta.c, meta.len as usize))
        } else {
            (meta.c, meta.len as usize)
        };
        if !names.may_contain(confirm) {
            continue;
        }
        let Some(kind) =
            bald_resolve_extract_types::demand::summary_kind::<PLUGIN>(symbol, meta.flags, mixed, names.track_weak)
        else {
            continue;
        };
        if let Some(slot) = names.find(confirm, len) {
            hits.push((slot, kind));
        }
    }
}
