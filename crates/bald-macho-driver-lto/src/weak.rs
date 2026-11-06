//! Preserve original input ownership of equally weak native and IR bodies.
use anyhow::Result;
use bald_llvm_lto::Session;
use bald_macho_load_types::LoadedState;
use bald_macho_types::{N_EXT, N_UNDF, N_WEAK_DEF, N_WEAK_REF};
use rustc_hash::{FxHashMap, FxHashSet};

pub fn select(state: &mut LoadedState<'_>, session: &Session) -> Result<(FxHashSet<Vec<u8>>, FxHashSet<Vec<u8>>)> {
    let mut visible = FxHashSet::default();
    let order = state.input_order.as_ref();
    let mut strong = FxHashSet::default();
    let mut weak = FxHashMap::default();
    let record = !state.dylibs.is_empty();
    let mut defined = FxHashSet::default();
    let mut references = FxHashMap::default();
    for input in &state.bitcode {
        let position =
            order.and_then(|order| order.get(&(input.bytes().as_ptr() as usize))).copied().unwrap_or((usize::MAX, 0));
        for (name, flags) in &input.metadata(session)?.symbols {
            if record && matches!(flags & 0x700, 0x100 | 0x200 | 0x300) {
                defined.insert(name.to_vec());
            }
            if record && matches!(flags & 0x700, 0x400 | 0x500) {
                let weak = flags & 0x700 == 0x500;
                references.entry(name.to_vec()).and_modify(|old| *old &= weak).or_insert(weak);
            }
            if flags & 0x700 == 0x400 {
                strong.insert(name.to_vec());
            }
            if flags & 0x700 == 0x300 && order.is_some() {
                weak.entry(name.as_slice())
                    .and_modify(|old: &mut (usize, usize)| *old = (*old).min(position))
                    .or_insert(position);
            }
        }
    }
    if record {
        state.lto_strong_references.extend(strong.iter().filter(|name| !defined.contains(*name)).cloned());
        state.lto_strong_references.retain(|name| !defined.contains(name));
        references.retain(|name, _| !defined.contains(name));
    }
    for object in &mut state.objects {
        let position =
            order.and_then(|order| order.get(&(object.data.as_ptr() as usize))).copied().unwrap_or((usize::MAX, 0));
        let losers: Vec<_> = (0..object.symbols.len())
            .filter_map(|index| {
                let symbol = object.symbols[index];
                if record && !symbol.is_stab() && symbol.is_ext() && (!symbol.is_undef() || symbol.is_common()) {
                    state.lto_strong_references.remove(object.sym_name(&symbol));
                    references.remove(object.sym_name(&symbol));
                }
                if !symbol.is_stab()
                    && symbol.is_ext()
                    && symbol.is_undef()
                    && let Some(weak) = references.get_mut(object.sym_name(&symbol))
                {
                    *weak &= symbol.n_desc & N_WEAK_REF != 0;
                }
                if symbol.is_ext()
                    && symbol.is_undef()
                    && !symbol.is_common()
                    && symbol.n_desc & N_WEAK_REF != 0
                    && strong.contains(object.sym_name(&symbol))
                {
                    object.symbols[index].n_desc &= !N_WEAK_REF;
                }
                let weak_external = symbol.is_ext() && symbol.is_weak_def();
                if order.is_some() && weak_external && !symbol.is_private_ext() && symbol.n_desc & N_WEAK_REF == 0 {
                    visible.insert(object.sym_name(&symbol).to_vec());
                }
                (weak_external && weak.get(object.sym_name(&symbol)).is_some_and(|&ir| ir < position)).then_some(index)
            })
            .collect();
        for index in losers {
            let reference = if strong.contains(object.sym_name(&object.symbols[index])) { 0 } else { N_WEAK_REF };
            let symbol = &mut object.symbols[index];
            symbol.n_type = N_UNDF | N_EXT;
            symbol.n_sect = 0;
            symbol.n_value = 0;
            symbol.n_desc = (symbol.n_desc & !(N_WEAK_DEF | N_WEAK_REF)) | reference;
        }
    }
    // Input definitions never used a same-named dylib export, even when LTO
    // removes their bodies and callers. Keep only true pre-codegen imports.
    state.lto_references = references.into_iter().collect();
    Ok((visible, strong))
}
