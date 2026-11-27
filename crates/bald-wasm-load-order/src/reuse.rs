//! Retain ordering/closure replay over current native and bitcode symbols.
//! Compilation and its diagnostics run before their generated rows are used.
use crate::load_order::{Input, Order};
use bald_relink_reuse::{Key, Session};
fn proof(input: &Input<'_>) -> Option<[u8; 16]> {
    let mut key = Key::default();
    key.bytes(b"wasm-archive-order");
    key.word(input.eager as u64);
    key.word(input.names as u64);
    for bytes in [
        serde_json::to_vec(input.positions).ok()?,
        serde_json::to_vec(input.definitions).ok()?,
        serde_json::to_vec(input.members).ok()?,
        serde_json::to_vec(input.symbols).ok()?,
        serde_json::to_vec(input.bitcode).ok()?,
        serde_json::to_vec(input.bitcode_positions).ok()?,
        serde_json::to_vec(input.bitcode_members).ok()?,
        serde_json::to_vec(input.selected_for).ok()?,
        serde_json::to_vec(input.roots).ok()?,
        serde_json::to_vec(input.generated).ok()?,
        serde_json::to_vec(input.active).ok()?,
    ] {
        key.bytes(&bytes);
    }
    // A library offers a set of names at one position. Hash-map iteration
    // order within that set cannot affect any name's definition state.
    let mut libraries = input.libraries.to_vec();
    for (_, names) in &mut libraries {
        names.sort_unstable();
    }
    key.bytes(&serde_json::to_vec(&libraries).ok()?);
    for name in 0..input.names {
        key.optional((input.provider)(name).map(|member| member as u64));
    }
    Some(key.finish())
}
fn permutation(values: &[usize], count: usize) -> bool {
    if values.len() != count {
        return false;
    }
    let mut seen = vec![false; count];
    values.iter().all(|&value| seen.get_mut(value).is_some_and(|seen| !std::mem::replace(seen, true)))
}
fn valid(order: &Order, input: &Input<'_>) -> bool {
    let objects = input.active.len();
    order.symbol_ranks.len() == input.names
        && order.object_end_ranks.len() == objects
        && order.object_end_ranks.iter().all(|&rank| rank == usize::MAX || rank <= input.names)
        && order.symbol_ranks.iter().all(|&rank| rank == usize::MAX || rank < input.names)
        && order.mixed_parse.iter().all(|&file| file < objects + input.bitcode.file_count())
        && order.file_parse.starts_with(&order.mixed_parse)
        && order.bitcode_parse.iter().all(|&file| file < input.bitcode.file_count())
        && (input.bitcode.file_count() == 0 || permutation(&order.file_parse, objects + input.bitcode.file_count()))
        && order.shared_weak.iter().all(|&(oi, _)| oi < objects + input.bitcode.file_count())
        && permutation(&order.list, objects)
        && permutation(&order.parse, objects)
        && order
            .first_definitions
            .iter()
            .chain(&order.contested)
            .all(|&(name, file)| name < input.names && file < objects.saturating_add(input.bitcode.file_count()))
        && order
            .extractions
            .iter()
            .all(|&(member, name)| member < input.positions.len() && name.is_none_or(|name| name < input.names))
        && order.unselected.iter().all(|&(member, name)| member < input.positions.len() && name < input.names)
        && order.unreached.iter().all(|&member| member < input.positions.len())
}
pub fn order(input: &Input<'_>, session: Option<&Session>) -> Order {
    if input.trace {
        return crate::load_order::order(input);
    }
    let key = session.and_then(|_| proof(input));
    if let Some((session, key)) = session.zip(key)
        && let Some(bytes) = session.probe_plan(bald_relink_reuse::PlanPhase::ArchiveOrder, key)
        && let Ok(order) = serde_json::from_slice::<Order>(&bytes)
        && valid(&order, input)
    {
        session.accept_plan(bald_relink_reuse::PlanPhase::ArchiveOrder, key, bytes);
        return order;
    }
    let order = crate::load_order::order(input);
    if let Some((session, key)) = session.zip(key)
        && let Ok(bytes) = serde_json::to_vec(&order)
    {
        session.record(key, &bytes);
    }
    order
}
