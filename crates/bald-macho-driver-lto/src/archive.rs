//! Only interleaved native/IR links replay eager reads beside lazy registration.
use anyhow::Result;
use bald_llvm_lto::Session;
use bald_macho_driver_archive::{lto::Symbols, ordered};
use bald_macho_load_types::LoadedState;
use bald_macho_names::{NameId, NameTable};
use rustc_hash::FxHashMap;

type Eager = ((usize, usize), Symbols);

pub fn eager(state: &LoadedState<'_>, names: &mut NameTable<'_>, lto: &Session) -> Result<Vec<Eager>> {
    let position = |data: &[u8]| {
        state
            .input_order
            .as_ref()
            .and_then(|order| order.get(&(data.as_ptr() as usize)))
            .copied()
            .unwrap_or((usize::MAX, 0))
    };
    let mut eager = Vec::with_capacity(state.objects.len() + state.bitcode.len());
    for object in &state.objects {
        let mut symbols = Symbols::default();
        for (index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_ext() {
                continue;
            }
            let name = super::intern_lto_name(names, object.sym_name(symbol))?;
            if (!symbol.is_undef() || symbol.is_common()) && !object.is_lto_weak_loser(index) {
                symbols.defined.push(name);
            } else {
                symbols.undefined.push(name);
            }
        }
        eager.push((position(object.data), symbols));
    }
    for module in &state.bitcode {
        eager.push((position(module.bytes()), super::intern_lto_module_symbols(names, lto, module)?));
    }
    Ok(eager)
}

pub fn select(
    symbols: &[Symbols],
    positions: &[((usize, usize), usize)],
    forced: &[u8],
    providers: &FxHashMap<NameId, usize>,
    eager: &[Eager],
    roots: &[NameId],
    count: usize,
) -> Result<Vec<bool>> {
    let objects: Vec<_> = eager
        .iter()
        .map(|(_, symbols)| {
            (
                symbols.defined.iter().map(|name| name.index()).collect(),
                symbols.undefined.iter().map(|name| name.index()).collect(),
            )
        })
        .collect();
    let members: Vec<_> = symbols
        .iter()
        .map(|symbols| {
            Some(bald_archive_providers::Symbols {
                defined: symbols.defined.iter().map(|name| name.index()).collect(),
                undefined: symbols.undefined.iter().map(|name| name.index()).collect(),
            })
        })
        .collect();
    let mut definers = vec![usize::MAX; count];
    for (&name, &member) in providers {
        definers[name.index()] = member;
    }
    let forced: Vec<_> = (0..symbols.len()).map(|index| forced.get(index).is_some_and(|rank| *rank != 0)).collect();
    // -ObjC forced members precede ordinary lazy names within their archive.
    let mut order: Vec<_> = eager
        .iter()
        .enumerate()
        .map(|(index, (position, _))| ((*position, false), index))
        .chain(positions.iter().map(|&(position, index)| ((position, !forced[index]), objects.len() + index)))
        .collect();
    order.sort_by_key(|&((position, lazy), _)| (position.0, lazy, position.1));
    let order: Vec<_> = order.into_iter().map(|(_, index)| index).collect();
    let roots: Vec<_> = roots.iter().map(|name| name.index()).collect();
    let mut selected = vec![false; symbols.len()];
    ordered::extract(
        ordered::Inputs { objects: &objects, members: &members, order: &order, definers: &definers, forced: &forced },
        &roots,
        |member, _| selected[member] = true,
    )?;
    Ok(selected)
}
