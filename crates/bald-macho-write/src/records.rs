use anyhow::{Context, Result};
use rayon::prelude::*;

use bald_macho_core::{Def, is_temporary_name};
use bald_macho_ids::{AtomId, InputSectionId, InputSymbolId, ObjectId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::NameId;
use bald_macho_types::{
    N_ABS, N_EXT, N_FUN, N_GSYM, N_OSO, N_PEXT, N_SECT, N_SO, N_STSYM, N_WEAK_DEF, Nlist64,
    REFERENCED_DYNAMICALLY, S_ATTR_PURE_INSTRUCTIONS,
};

use crate::{is_exported, output_section_number};
use bald_macho_write_inputs::View;
use rustc_hash::FxHashMap;

use bald_macho_symtab_events::{Event, Name, symbol};

pub(crate) fn per_object<'data, S: Send>(
    input: &View<'_, 'data>,
    init: impl Fn() -> S + Sync + Send,
    events: impl Fn(&mut S, ObjectId, &'data MachoObject<'data>) -> Result<Vec<Event<'data>>>
    + Sync
    + Send,
) -> Result<Vec<Vec<Event<'data>>>> {
    input
        .objects
        .par_iter()
        .enumerate()
        .map_init(init, |state, (index, object)| {
            events(state, ObjectId::from_usize_unchecked(index), object)
        })
        .collect()
}

pub(crate) fn debug_map<'data>(
    input: &View<'_, 'data>,
    common_owners: &FxHashMap<NameId, usize>,
    oso_paths: &mut bald_macho_debug::OsoPathResolver,
    object_id: ObjectId,
    object: &'data MachoObject<'data>,
) -> Result<Vec<Event<'data>>> {
    if object.symbols.iter().any(|symbol| symbol.is_stab()) {
        forward_debug_map(input, object_id, object)
    } else if object
        .sections
        .iter()
        .any(|section| section.segname == "__DWARF")
    {
        debug_object(input, common_owners, object_id, object, oso_paths)
    } else {
        Ok(Vec::new())
    }
}

fn forward_debug_map<'data>(
    input: &View<'_, 'data>,
    object_id: ObjectId,
    object: &'data MachoObject<'data>,
) -> Result<Vec<Event<'data>>> {
    let common_names = std::cell::OnceCell::new();
    let mut omitted_function = false;
    let mut events = Vec::new();
    for (symbol_index, symbol) in object
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, symbol)| symbol.is_stab())
    {
        let name = object.sym_name(symbol);
        if symbol.n_type == N_FUN {
            if !name.is_empty() {
                omitted_function = input.folded.is_some_and(|folded| {
                    object.sections.iter().enumerate().any(|(index, section)| {
                        symbol.n_value >= section.addr
                            && symbol.n_value - section.addr < section.size
                            && folded.contains_key(&AtomId::from_indices_unchecked(
                                object_id.index(),
                                index,
                            ))
                    })
                });
            }
            if omitted_function {
                continue;
            }
        }
        let id = input
            .object_names
            .get(InputSymbolId::from_indices_unchecked(
                object_id.index(),
                symbol_index,
            ));
        let interned = Name::Named(id);
        let mut output = *symbol;
        match symbol.n_type {
            N_SO | N_OSO | bald_macho_types::N_AST => {}
            N_FUN if name.is_empty() => {}
            N_GSYM
                if symbol.n_sect == 0
                    && common_names
                        .get_or_init(|| {
                            object
                                .symbols
                                .iter()
                                .enumerate()
                                .filter(|(_, s)| s.is_common())
                                .map(|(i, _)| {
                                    input
                                        .object_names
                                        .get(InputSymbolId::from_indices_unchecked(
                                            object_id.index(),
                                            i,
                                        ))
                                })
                                .collect::<rustc_hash::FxHashSet<_>>()
                        })
                        .contains(&id) =>
            {
                // Sectionless GSYMs from -r describe tentative declarations,
                // not input address zero. Do not transfer their ownership to a
                // later strong definition, whose own map describes its source.
                let Some(Def::Common { addr }) = input.globals.get(&id) else {
                    events.push(Event::Intern(interned));
                    continue;
                };
                let Some(common) = input.common_syms.first() else {
                    continue;
                };
                output.n_sect = common.section;
                output.n_value = *addr;
            }
            _ => {
                let Some((section, address)) = bald_macho_debug::address::translate_input_address(
                    object,
                    input.placements,
                    input.out_secs,
                    input.sec_order,
                    object_id,
                    symbol.n_value,
                )?
                else {
                    events.push(Event::Intern(interned));
                    continue;
                };
                output.n_sect = section;
                output.n_value = address;
            }
        }
        events.push(Event::Symbol {
            name: interned,
            n_type: output.n_type,
            n_sect: output.n_sect,
            n_desc: output.n_desc,
            n_value: output.n_value,
        });
    }
    Ok(events)
}

fn debug_object<'data>(
    input: &View<'_, 'data>,
    common_owners: &FxHashMap<NameId, usize>,
    object_id: ObjectId,
    object: &'data MachoObject<'data>,
    oso_paths: &mut bald_macho_debug::OsoPathResolver,
) -> Result<Vec<Event<'data>>> {
    let source = bald_macho_debug::dwarf_source_path(object).unwrap_or_else(|| object.name.clone());
    let source = bald_input_file_name::restore(source.as_bytes()).into_owned();
    let mut events = vec![symbol(Name::Owned(source), N_SO, 0, 0)];
    let mut object_path = oso_paths
        .resolve(&object.name)
        .with_context(|| format!("cannot resolve debug object path {}", object.name))?;
    bald_macho_debug::strip_oso_prefix(&mut object_path, input.oso_prefix);
    events.push(Event::Symbol {
        name: Name::Owned(object_path),
        n_type: N_OSO,
        n_sect: 0,
        n_desc: 1,
        n_value: oso_paths.timestamp(&object.name)?,
    });
    let mut symbols = Vec::new();
    for (index, sym) in object
        .symbols
        .iter()
        .enumerate()
        .filter(|(_, s)| !s.is_stab())
    {
        let id = InputSymbolId::from_indices_unchecked(object_id.index(), index);
        if sym.is_common()
            && common_owners.get(&input.object_names.get(id)) == Some(&object_id.index())
        {
            if let Some(Def::Common { addr }) = input.globals.get(&input.object_names.get(id))
                && let Some(allocated) = input.common_syms.first()
            {
                events.push(symbol(
                    Name::Named(input.object_names.get(id)),
                    N_GSYM,
                    allocated.section,
                    *addr,
                ));
            }
        } else if sym.is_defined_sect() && !is_temporary_name(object.sym_name(sym)) {
            symbols.push((object.sym_sect[index], sym.n_value, id.symbol()));
        }
    }
    symbols.sort_unstable();
    for section in symbols.chunk_by(|a, b| a.0 == b.0) {
        debug_section(input, object_id, object, section, &mut events)?;
    }
    if events.len() == 2 {
        return Ok(Vec::new());
    }
    events.push(symbol(Name::Bytes(b""), N_SO, 1, 0));
    Ok(events)
}

fn debug_section<'data>(
    input: &View<'_, 'data>,
    object_id: ObjectId,
    object: &'data MachoObject<'data>,
    symbols: &[(InputSectionId, u64, SymbolId)],
    events: &mut Vec<Event<'data>>,
) -> Result<()> {
    let section_id = symbols[0].0;
    let Some(input_section) = object.sections.get(section_id.index()) else {
        return Ok(());
    };
    let Some(placement) = input.placements.get(AtomId::new(object_id, section_id)) else {
        return Ok(());
    };
    let is_code = input_section.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
    if is_code
        && input
            .folded
            .is_some_and(|folded| folded.contains_key(&AtomId::new(object_id, section_id)))
    {
        return Ok(());
    }
    for (position, &(_, value, symbol_id)) in symbols.iter().enumerate() {
        let sym = &object.symbols[symbol_id.index()];
        let kept = sym.is_ext() && !is_hidden(input, object_id, symbol_id.index());
        let exported = kept && is_exported(input, object.sym_name(sym));
        if !exported
            && (input.discard_locals
                || input.policy.local.as_ref().is_some_and(|(keep, patterns)| {
                    patterns.matches(object.sym_name(sym)) != *keep
                }))
        {
            continue;
        }
        let name = input
            .object_names
            .get(InputSymbolId::new(object_id, symbol_id));
        let address = input.out_secs[placement.out_sec.index()].addr
            + placement.offset
            + (value - input_section.addr);
        let output_section = output_section_number(input, placement.out_sec)?;
        if is_code {
            let end = symbols
                .get(position + 1)
                .map(|&(_, next, _)| next)
                .unwrap_or(input_section.addr + input_section.size);
            events.push(symbol(Name::Named(name), N_FUN, output_section, address));
            events.push(symbol(
                Name::Bytes(b""),
                N_FUN,
                0,
                end.saturating_sub(value),
            ));
        } else {
            let n_type = if object.symbols[symbol_id.index()].is_ext() {
                N_GSYM
            } else {
                N_STSYM
            };
            events.push(symbol(Name::Named(name), n_type, output_section, address));
        }
    }
    Ok(())
}

pub(crate) fn local_symbols<'data>(
    input: &View<'_, 'data>,
    object_id: ObjectId,
    object: &'data MachoObject<'data>,
) -> Result<Vec<Event<'data>>> {
    let mut events = Vec::new();
    let unfiltered = input.exported.is_none() && input.unexported.is_none();
    for (symbol_index, symbol) in object.symbols.iter().enumerate() {
        if symbol.is_stab() || !(symbol.is_defined_sect() || symbol.is_absolute()) {
            continue;
        }
        let name = object.sym_name(symbol);
        let hidden = symbol.is_ext() && is_hidden(input, object_id, symbol_index);
        if (symbol.is_ext() && !hidden && (unfiltered || is_exported(input, name)))
            || is_temporary_name(name)
        {
            continue;
        }
        if let Some((keep, patterns)) = &input.policy.local
            && patterns.matches(name) != *keep
        {
            continue;
        }
        // A local absolute symbol keeps its value, in no section, as lld
        // lists it.
        if symbol.is_absolute() {
            let n_type = if symbol.is_ext() {
                N_ABS | N_PEXT
            } else {
                N_ABS
            };
            events.push(symbol_named(
                input,
                object_id,
                symbol_index,
                n_type,
                0,
                symbol.n_value,
            ));
            continue;
        }
        let section_id = object.sym_sect[symbol_index];
        // An external made local, by its visibility or an export list, is
        // listed once, as the copy resolution chose.
        if symbol.is_ext()
            && symbol.is_weak_def()
            && !is_chosen(input, object_id, symbol_index, section_id)
        {
            continue;
        }
        let Some(placement) = input.placements.get(AtomId::new(object_id, section_id)) else {
            continue;
        };
        let input_section = &object.sections[section_id.index()];
        let address = input.out_secs[placement.out_sec.index()].addr
            + placement.offset
            + (symbol.n_value - input_section.addr);
        // An external ends up local as "was a private external", whether
        // its visibility or an export list hid it.
        events.push(symbol_named(
            input,
            object_id,
            symbol_index,
            if symbol.is_ext() {
                N_SECT | N_PEXT
            } else {
                N_SECT
            },
            output_section_number(input, placement.out_sec)?,
            address,
        ));
    }
    Ok(events)
}

/// Whether an external definition's merged visibility is hidden, as for a
/// private extern or a weak name resolution found hidden.
fn is_hidden(input: &View<'_, '_>, object_id: ObjectId, symbol_index: usize) -> bool {
    let symbol = &input.objects[object_id.index()].symbols[symbol_index];
    if !symbol.is_weak_def() {
        return symbol.is_private_ext();
    }
    input
        .hidden_weak
        .contains(&input.object_names.get(InputSymbolId::new(
            object_id,
            SymbolId::from_usize_unchecked(symbol_index),
        )))
}

/// Whether resolution chose this copy of a weak definition.
fn is_chosen(
    input: &View<'_, '_>,
    object_id: ObjectId,
    symbol_index: usize,
    section_id: InputSectionId,
) -> bool {
    let symbol = &input.objects[object_id.index()].symbols[symbol_index];
    matches!(
        input.globals.get(&input.object_names.get(InputSymbolId::new(
            object_id,
            SymbolId::from_usize_unchecked(symbol_index),
        ))),
        Some(&Def::Section { obj, sect, value })
            if obj == object_id && sect == section_id && value == symbol.n_value
    )
}

pub(crate) fn defined_symbols<'data>(
    input: &View<'_, 'data>,
    object_id: ObjectId,
    object: &'data MachoObject<'data>,
) -> Result<Vec<Event<'data>>> {
    let mut events = Vec::new();
    let unfiltered = input.exported.is_none() && input.unexported.is_none();
    for (symbol_index, symbol) in object.symbols.iter().enumerate() {
        if symbol.is_stab()
            || !symbol.is_ext()
            || !(symbol.is_absolute() || symbol.is_defined_sect())
        {
            continue;
        }
        let (output_section, address, kind) = if symbol.is_absolute() {
            (0, symbol.n_value, N_ABS)
        } else {
            let section_id = object.sym_sect[symbol_index];
            if symbol.is_weak_def() && !is_chosen(input, object_id, symbol_index, section_id) {
                continue;
            }
            let Some(placement) = input.placements.get(AtomId::new(object_id, section_id)) else {
                continue;
            };
            let address = input.out_secs[placement.out_sec.index()].addr
                + placement.offset
                + (symbol.n_value - object.sections[section_id.index()].addr);
            (
                output_section_number(input, placement.out_sec)?,
                address,
                N_SECT,
            )
        };
        let name = object.sym_name(symbol);
        let hidden = is_hidden(input, object_id, symbol_index);
        let weak = if kind == N_SECT { N_WEAK_DEF } else { 0 };
        let desc = symbol.n_desc & (weak | REFERENCED_DYNAMICALLY);
        // Keep the chosen definition's attributes even when its own name is hidden.
        if !input.aliases.is_empty() {
            events.push(Event::Defined(
                name,
                Nlist64 {
                    n_type: kind | if hidden { N_PEXT } else { N_EXT },
                    n_sect: output_section,
                    n_desc: desc,
                    n_value: address,
                    ..*symbol
                },
            ));
        }
        if !hidden && (unfiltered || is_exported(input, name)) {
            let mut event = symbol_named(
                input,
                object_id,
                symbol_index,
                kind | N_EXT,
                output_section,
                address,
            );
            if let Event::Symbol { n_desc, .. } = &mut event {
                *n_desc = desc;
            }
            events.push(event);
        }
    }
    Ok(events)
}

fn symbol_named<'data>(
    input: &View<'_, 'data>,
    object_id: ObjectId,
    symbol_index: usize,
    n_type: u8,
    n_sect: u8,
    n_value: u64,
) -> Event<'data> {
    let name = input
        .object_names
        .get(InputSymbolId::from_indices_unchecked(
            object_id.index(),
            symbol_index,
        ));
    symbol(Name::Named(name), n_type, n_sect, n_value)
}
