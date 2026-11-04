//! Per-object PE symbol-address work.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_ABSOLUTE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_write_plan::{Def, NO_RVA};
use bald_pe_write_prepare::Prepared;
pub enum Definition<'a> {
    Input(&'a [u8], Def, usize),
    /// A definition in a COMDAT that /OPT:REF collected: never chosen,
    /// but still a duplicate of any other definition.
    Collected(&'a [u8]),
    Absolute(&'a [u8], u64, usize),
    Section(&'a [u8]),
    /// An actual undefined symbol whose alternate name may become a public.
    Alias(&'a [u8]),
    Error(anyhow::Error),
}

fn fresh<'a, const EMPTY: bool, const WIDE: bool, const ALIASES: bool>(
    object_index: usize,
    object: &'a CoffObject<'a>,
    prepared: &Prepared<'a>,
    absolute_values: &[u64],
) -> (Vec<u64>, Vec<Definition<'a>>) {
    let mut local = vec![NO_RVA; object.symbols.len()];
    let mut events = Vec::new();
    for (symbol_index, symbol) in object.symbols.iter().enumerate() {
        if symbol.section_number <= 0 {
            if ALIASES
                && symbol.section_number == 0
                && symbol.value == 0
                && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            {
                let name = object.symbol_name(symbol);
                if prepared.alternate_by_source.contains_key(name) {
                    events.push(Definition::Alias(name));
                }
            }
            if symbol.section_number == 0 && symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_SECTION {
                events.push(Definition::Section(object.symbol_name(symbol)));
            }
            if symbol.section_number == IMAGE_SYM_ABSOLUTE && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
                events.push(Definition::Absolute(
                    object.symbol_name(symbol),
                    if WIDE { absolute_values[symbol_index] } else { u64::from(symbol.value) },
                    symbol_index,
                ));
            }
            continue;
        }
        let section_index = symbol.section_number as usize - 1;
        let Some(placement) = prepared.placements[object_index].get(section_index) else {
            events.push(Definition::Error(anyhow::anyhow!(
                "{}: symbol {symbol_index} names section {} but the object has {}",
                object.name,
                symbol.section_number,
                prepared.placements[object_index].len()
            )));
            break;
        };
        if placement.dropped {
            if placement.collected
                && !(placement.local_only
                    && prepared.comdats[object_index][section_index]
                        .is_some_and(|role| role.replaces_name(object.symbol_name(symbol))))
                && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            {
                events.push(Definition::Collected(object.symbol_name(symbol)));
            }
            continue;
        }
        if placement.local_only
            && symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
            && prepared.comdats[object_index][section_index]
                .is_some_and(|role| role.replaces_name(object.symbol_name(symbol)))
        {
            continue;
        }
        // An output section with no storage is omitted from the image. Its
        // symbols have no address; unused empty contributions remain legal.
        if EMPTY && prepared.outsecs[placement.out.index()].size == 0 {
            continue;
        }
        let value =
            if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_SECTION { 0 } else { symbol.value as u64 };
        let rva = prepared.outsecs[placement.out.index()].rva + placement.off + value;
        local[symbol_index] = rva;
        if symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL {
            events.push(Definition::Input(
                object.symbol_name(symbol),
                Def::from_input(rva, placement.out, object_index, symbol_index),
                symbol_index,
            ));
        }
    }
    (local, events)
}
/// Computing an object's symbol addresses is one pass over its symbol
/// table. Retaining them hashed the same table and decoded a JSON copy:
/// 42M instructions against 2.6M fresh on Rust's MinGW std link.
pub fn events<'a>(
    index: usize,
    o: &'a CoffObject<'a>,
    p: &Prepared<'a>,
    absolute_values: &[u64],
    collect_aliases: bool,
) -> (Vec<u64>, Vec<Definition<'a>>) {
    // Omitted outputs are uncommon. Keep their validation out of the normal
    // per-symbol loop; the section list is much smaller than a symbol table.
    let empty = p.outsecs.iter().any(|section| section.size == 0);
    let wide = !absolute_values.is_empty() && index == 0 && o.name == "<defsym>";
    match (empty, wide, collect_aliases && !p.directive_aliases.is_empty()) {
        (true, true, false) => fresh::<true, true, false>(index, o, p, absolute_values),
        (true, false, false) => fresh::<true, false, false>(index, o, p, &[]),
        (false, true, false) => fresh::<false, true, false>(index, o, p, absolute_values),
        (false, false, false) => fresh::<false, false, false>(index, o, p, &[]),
        (true, true, true) => fresh::<true, true, true>(index, o, p, absolute_values),
        (true, false, true) => fresh::<true, false, true>(index, o, p, &[]),
        (false, true, true) => fresh::<false, true, true>(index, o, p, absolute_values),
        (false, false, true) => fresh::<false, false, true>(index, o, p, &[]),
    }
}
