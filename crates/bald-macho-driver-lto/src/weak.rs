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
    for input in &state.bitcode {
        let position =
            order.and_then(|order| order.get(&(input.bytes().as_ptr() as usize))).copied().unwrap_or((usize::MAX, 0));
        for (name, flags) in &input.metadata(session)?.symbols {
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
    for object in &mut state.objects {
        let position =
            order.and_then(|order| order.get(&(object.data.as_ptr() as usize))).copied().unwrap_or((usize::MAX, 0));
        let losers: Vec<_> = (0..object.symbols.len())
            .filter_map(|index| {
                let symbol = object.symbols[index];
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
    Ok((visible, strong))
}
