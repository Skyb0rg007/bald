//! Preserve original input ownership of equally weak native and IR bodies.
use anyhow::Result;
use bald_llvm_lto::Session;
use bald_macho_load_types::LoadedState;
use bald_macho_types::{N_EXT, N_UNDF, N_WEAK_DEF, N_WEAK_REF};
use rustc_hash::{FxHashMap, FxHashSet};

pub fn select(state: &mut LoadedState<'_>, session: &Session) -> Result<FxHashSet<Vec<u8>>> {
    let mut visible = FxHashSet::default();
    let Some(order) = &state.input_order else {
        return Ok(visible);
    };
    let mut weak = FxHashMap::default();
    for input in &state.bitcode {
        let position = order.get(&(input.bytes().as_ptr() as usize)).copied().unwrap_or((usize::MAX, 0));
        for (name, flags) in &input.metadata(session)?.symbols {
            if flags & 0x700 == 0x300 {
                weak.entry(name.as_slice())
                    .and_modify(|old: &mut (usize, usize)| *old = (*old).min(position))
                    .or_insert(position);
            }
        }
    }
    for object in &mut state.objects {
        let position = order.get(&(object.data.as_ptr() as usize)).copied().unwrap_or((usize::MAX, 0));
        let losers: Vec<_> = object
            .symbols
            .iter()
            .enumerate()
            .filter_map(|(index, symbol)| {
                let weak_external = symbol.is_ext() && symbol.is_weak_def();
                if weak_external && !symbol.is_private_ext() && symbol.n_desc & N_WEAK_REF == 0 {
                    visible.insert(object.sym_name(symbol).to_vec());
                }
                (weak_external && weak.get(object.sym_name(symbol)).is_some_and(|&ir| ir < position)).then_some(index)
            })
            .collect();
        for index in losers {
            let symbol = &mut object.symbols[index];
            symbol.n_type = N_UNDF | N_EXT;
            symbol.n_sect = 0;
            symbol.n_value = 0;
            symbol.n_desc = (symbol.n_desc & !N_WEAK_DEF) | N_WEAK_REF;
        }
    }
    Ok(visible)
}
