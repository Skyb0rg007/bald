//! `.symtab` after a re-placing patch: the changed objects' old entries
//! replaced by their current ones, locals before globals.

use bald_elf_replace_elf::{STV_DEFAULT, Symbol, string};
use bald_elf_replace_headers::{self as headers, Symbols, Tables};
use bald_elf_replace_image::Image;
use bald_elf_replace_object::Object;
use bald_elf_replace_plan::{Old, Plan, replaced};
use bald_elf_replace_state::State;
use bald_elf_types::{STB_LOCAL, STT_FILE, STT_SECTION, STT_TLS};

pub fn rewrite(
    image: &Image<'_>,
    state: &State,
    objects: &[(&Object<'_>, &Old)],
    plan: &Plan,
    _tables: &Tables,
) -> Result<Symbols, String> {
    let table = image.symtab.ok_or("the image has no symbol table")?;
    let section = image.elf.sections[table];
    let old = image
        .elf
        .symbols(table)
        .ok_or("the image's symbols are malformed")?;
    let mut strtab = image
        .elf
        .bytes(usize::try_from(section.link).map_err(|_| "bad .strtab")?)
        .ok_or("the image's .strtab is malformed")?
        .to_vec();
    let first_global = usize::try_from(section.info).map_err(|_| "bad .symtab")?;
    let replaced_spans = replaced(objects, false);
    let in_old = |address: u64| replaced_spans.contains(address);
    let replaced = |symbol: &Symbol| {
        symbol.in_section()
            && !matches!(symbol.kind(), STT_FILE | STT_SECTION)
            && in_old(symbol.value)
    };
    let section_of = headers::section_of(image, state);
    let mut locals: Vec<Symbol> = Vec::new();
    let mut globals: Vec<Symbol> = Vec::new();
    for (i, symbol) in old.iter().enumerate().skip(1) {
        if replaced(symbol) {
            continue;
        }
        let mut kept = *symbol;
        // A thread-local symbol's value is an offset in the template.
        if kept.in_section() && kept.kind() != STT_TLS {
            let owner = image.elf.sections.get(kept.shndx as usize);
            let same = owner.is_some_and(|s| {
                s.addr <= kept.value && kept.value <= s.addr.saturating_add(s.size)
            }) && image.elf.section_name(kept.shndx as usize)
                != Some(b".eh_frame".as_slice());
            if !same {
                kept.shndx = section_of(kept.value);
            }
        }
        if i < first_global {
            locals.push(kept);
        } else {
            globals.push(kept);
        }
    }
    for (k, (object, _)) in objects.iter().enumerate() {
        let laid = &plan.objects[k];
        for (i, symbol) in object.symbols.iter().enumerate().skip(1) {
            // A changed object's thread-locals stay where they were, and so
            // do their entries.
            if !symbol.in_section() || matches!(symbol.kind(), STT_FILE | STT_SECTION | STT_TLS) {
                continue;
            }
            let name = object.symbol_name(i);
            let Some(base) = (laid.address.get(symbol.shndx as usize).copied().flatten())
                .filter(|_| laid.live[symbol.shndx as usize])
            else {
                continue;
            };
            if name.is_empty() || name.starts_with(b".L") {
                continue;
            }
            let local = symbol.binding() == STB_LOCAL;
            let value = if local {
                base + symbol.value
            } else {
                // A weak copy that lost names nothing: the winner's entry stays.
                let Some(pinned) = plan.defined[k].get(name) else {
                    continue;
                };
                pinned.address
            };
            let offset = u32::try_from(strtab.len()).map_err(|_| ".strtab is too large")?;
            strtab.extend_from_slice(name);
            strtab.push(0);
            let mut entry = Symbol {
                name: offset,
                value,
                shndx: section_of(value),
                ..*symbol
            };
            // A moved pinned function's body is named too, as a local:
            // what runs there is the function, not its thunk.
            if !local && value != base + symbol.value {
                let body = u32::try_from(strtab.len()).map_err(|_| ".strtab is too large")?;
                strtab.extend_from_slice(name);
                strtab.push(0);
                locals.push(Symbol {
                    name: body,
                    info: (STB_LOCAL << 4) | symbol.kind(),
                    other: STV_DEFAULT,
                    value: base + symbol.value,
                    shndx: section_of(base + symbol.value),
                    size: symbol.size,
                });
            }
            // As a full link writes a hidden global: local, still hidden.
            if !local && symbol.visibility() != STV_DEFAULT {
                entry.info = (STB_LOCAL << 4) | symbol.kind();
                locals.push(entry);
            } else if local {
                locals.push(entry);
            } else {
                globals.push(entry);
            }
        }
    }
    let first = u32::try_from(locals.len() + 1).map_err(|_| "too many symbols")?;
    let mut symtab = Symbol::default().encode().to_vec();
    for symbol in locals.iter().chain(&globals) {
        symtab.extend_from_slice(&symbol.encode());
    }
    let _ = string;
    Ok(Symbols {
        symtab,
        strtab,
        first_global: first,
    })
}
