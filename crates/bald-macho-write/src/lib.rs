//! Mach-O output emission: __unwind_info conversion, the output
//! symbol table, and the header/load-command writer.

use rustc_hash::{FxHashMap, FxHasher};
use std::hash::Hasher;

use bald_macho::{
    N_EXT, N_FUN, N_GSYM, N_OSO, N_SECT, N_SO, N_UNDF, Nlist64, REFERENCED_DYNAMICALLY,
    S_ATTR_PURE_INSTRUCTIONS,
};
use bald_macho_commands::out_sec_number;
use bald_macho_core::{Def, OutSec, Placement};
use bald_macho_input::MachoObject;

/// One offset per distinct name in the string table.
#[derive(Default)]
struct InternedNames {
    primary: FxHashMap<u64, u64>,
    collisions: Vec<(u64, u32, u32)>,
}

fn intern(strtab: &mut Vec<u8>, names: &mut InternedNames, name: &[u8]) -> u32 {
    if name.is_empty() {
        return 0;
    }
    let mut hasher = FxHasher::default();
    hasher.write(name);
    intern_hashed(strtab, names, name, hasher.finish())
}

fn intern_hashed(strtab: &mut Vec<u8>, names: &mut InternedNames, name: &[u8], hash: u64) -> u32 {
    if let Some(&packed) = names.primary.get(&hash) {
        let offset = packed as u32;
        let len = (packed >> 32) as u32;
        if strtab[offset as usize..offset as usize + len as usize] == *name {
            return offset;
        }
        for &(collision_hash, offset, len) in &names.collisions {
            if collision_hash == hash
                && strtab[offset as usize..offset as usize + len as usize] == *name
            {
                return offset;
            }
        }
    }
    let offset = strtab.len() as u32;
    strtab.extend_from_slice(name);
    strtab.push(0);
    let packed = ((name.len() as u64) << 32) | offset as u64;
    match names.primary.entry(hash) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(packed);
        }
        std::collections::hash_map::Entry::Occupied(_) => {
            names.collisions.push((hash, offset, name.len() as u32));
        }
    }
    offset
}

pub struct SymtabInputs<'a, 'names> {
    pub out_secs: &'a [OutSec],
    pub sec_order: &'a [usize],
    pub placements: &'a [Vec<Option<Placement>>],
    pub objects: &'a [MachoObject<'a>],
    pub common_syms: &'a [(Vec<u8>, u64, u8)],
    pub import_syms: &'a [Vec<u8>],
    pub import_ordinal: &'a FxHashMap<Vec<u8>, i64>,
    pub globals: &'a FxHashMap<&'names [u8], Def>,
    pub dylib: bool,
    pub base: u64,
    pub discard_locals: bool,
    // Emit a debug map (N_SO/N_OSO/N_FUN stabs) for objects carrying DWARF.
    pub debug_map: bool,
    // -exported_symbols_list: the only names that stay EXTERNAL. Anything
    // else defined here becomes a local symbol.
    pub exported: Option<&'a [String]>,
    // -unexported_symbols_list: names forced local whatever `exported` says.
    pub unexported: Option<&'a [String]>,
    // -alias: (existing symbol, new name). Each becomes a second external
    // entry at the same address, so both names resolve to one definition.
    pub aliases: &'a [(String, String)],
}

pub struct BuiltSymtab {
    pub nlists: Vec<Nlist64>,
    pub strtab: Vec<u8>,
    pub import_index: FxHashMap<Vec<u8>, u32>,
    pub nlocal: u32,
    pub ndef: u32,
}

pub fn build_symtab(input: &SymtabInputs<'_, '_>) -> BuiltSymtab {
    let mut builder = SymtabBuilder::new();
    let header_name: &[u8] = if input.dylib {
        b"__mh_dylib_header"
    } else {
        b"__mh_execute_header"
    };
    let text_section = input
        .out_secs
        .iter()
        .position(|section| section.segname == "__TEXT" && section.sectname == "__text")
        .map(|index| output_section_number(input, index))
        .unwrap_or(1);
    let header_is_local = !is_exported(input, header_name);

    builder.write_debug_map(input);
    builder.write_local_symbols(input);
    if header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, false);
    }
    let nlocal = builder.nlists.len() as u32;

    builder.write_defined_symbols(input);
    builder.write_common_symbols(input);
    if !header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, true);
    }
    builder.write_aliases(input.aliases);
    let ndef = builder.nlists.len() as u32 - nlocal;
    let import_index = builder.write_imports(input.import_syms, input.import_ordinal);

    BuiltSymtab {
        nlists: builder.nlists,
        strtab: builder.strtab,
        import_index,
        nlocal,
        ndef,
    }
}

struct SymtabBuilder<'data> {
    nlists: Vec<Nlist64>,
    strtab: Vec<u8>,
    interned: InternedNames,
    defined_at: FxHashMap<&'data [u8], (u8, u64)>,
}

impl<'data> SymtabBuilder<'data> {
    fn new() -> Self {
        Self {
            nlists: Vec::new(),
            strtab: vec![0],
            interned: InternedNames::default(),
            defined_at: FxHashMap::default(),
        }
    }

    fn push_symbol(&mut self, name: &[u8], n_type: u8, n_sect: u8, n_value: u64) {
        let n_strx = intern(&mut self.strtab, &mut self.interned, name);
        self.nlists.push(Nlist64 {
            n_strx,
            n_type,
            n_sect,
            n_desc: 0,
            n_value,
        });
    }

    fn write_debug_map<'names>(&mut self, input: &SymtabInputs<'data, 'names>) {
        if !input.debug_map || input.discard_locals {
            return;
        }
        let object_cwd = std::env::current_dir().ok();
        for (object_index, object) in input.objects.iter().enumerate() {
            if object.symbols.iter().any(|symbol| symbol.is_stab()) {
                self.forward_debug_map(input, object_index, object);
            } else if object
                .sections
                .iter()
                .any(|section| section.segname == "__DWARF")
            {
                self.write_debug_object(input, object_index, object, object_cwd.as_deref());
            }
        }
    }

    fn forward_debug_map<'names>(
        &mut self,
        input: &SymtabInputs<'data, 'names>,
        object_index: usize,
        object: &'data MachoObject,
    ) {
        for symbol in object.symbols.iter().filter(|symbol| symbol.is_stab()) {
            let name = object.sym_name(symbol);
            let mut output = *symbol;
            output.n_strx = intern(&mut self.strtab, &mut self.interned, name);
            match symbol.n_type {
                N_SO | N_OSO => {}
                N_FUN if name.is_empty() => {}
                _ => {
                    let Some((section, address)) =
                        translate_input_address(input, object_index, symbol.n_value)
                    else {
                        continue;
                    };
                    output.n_sect = section;
                    output.n_value = address;
                }
            }
            self.nlists.push(output);
        }
    }

    fn write_debug_object<'names>(
        &mut self,
        input: &SymtabInputs<'data, 'names>,
        object_index: usize,
        object: &'data MachoObject,
        object_cwd: Option<&std::path::Path>,
    ) {
        let source =
            bald_macho_debug::dwarf_source_path(object).unwrap_or_else(|| object.name.clone());
        self.push_symbol(source.as_bytes(), N_SO, 0, 0);

        let object_path = object_cwd.map_or_else(
            || bald_macho_debug::oso_path(&object.name),
            |cwd| bald_macho_debug::oso_path_from_cwd(&object.name, cwd),
        );
        let n_strx = intern(&mut self.strtab, &mut self.interned, object_path.as_bytes());
        self.nlists.push(Nlist64 {
            n_strx,
            n_type: N_OSO,
            n_sect: 0,
            n_desc: 1,
            n_value: 0,
        });

        let mut symbols_by_section: FxHashMap<usize, Vec<(u64, usize)>> = FxHashMap::default();
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            let name = object.sym_name(symbol);
            if is_temporary_name(name) {
                continue;
            }
            symbols_by_section
                .entry(object.sym_sect[symbol_index] as usize)
                .or_default()
                .push((symbol.n_value, symbol_index));
        }

        let mut sections: Vec<usize> = symbols_by_section.keys().copied().collect();
        sections.sort_unstable();
        for section_index in sections {
            let symbols = symbols_by_section
                .remove(&section_index)
                .unwrap_or_default();
            self.write_debug_section(input, object_index, object, section_index, symbols);
        }
        self.push_symbol(b"", N_SO, 1, 0);
    }

    fn write_debug_section<'names>(
        &mut self,
        input: &SymtabInputs<'data, 'names>,
        object_index: usize,
        object: &'data MachoObject,
        section_index: usize,
        mut symbols: Vec<(u64, usize)>,
    ) {
        let Some(input_section) = object.sections.get(section_index) else {
            return;
        };
        let Some(placement) = input.placements[object_index]
            .get(section_index)
            .copied()
            .flatten()
        else {
            return;
        };
        symbols.sort_unstable();
        let is_code = input_section.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
        for (position, &(value, symbol_index)) in symbols.iter().enumerate() {
            let symbol = &object.symbols[symbol_index];
            let name = object.sym_name(symbol);
            let address = input.out_secs[placement.out_sec].addr
                + placement.offset
                + (value - input_section.addr);
            let output_section = output_section_number(input, placement.out_sec);
            if is_code {
                let end = symbols
                    .get(position + 1)
                    .map(|&(next, _)| next)
                    .unwrap_or(input_section.addr + input_section.size);
                self.push_symbol(name, N_FUN, output_section, address);
                self.push_symbol(b"", N_FUN, 0, end.saturating_sub(value));
            } else if symbol.is_ext() {
                self.push_symbol(name, N_GSYM, output_section, address);
            }
        }
    }

    fn write_local_symbols<'names>(&mut self, input: &SymtabInputs<'data, 'names>) {
        if input.discard_locals {
            return;
        }
        for (object_index, object) in input.objects.iter().enumerate() {
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() || !symbol.is_defined_sect() {
                    continue;
                }
                let name = object.sym_name(symbol);
                if (symbol.is_ext() && is_exported(input, name)) || is_temporary_name(name) {
                    continue;
                }
                let section_index = object.sym_sect[symbol_index] as usize;
                let Some(placement) = input.placements[object_index]
                    .get(section_index)
                    .copied()
                    .flatten()
                else {
                    continue;
                };
                let input_section = &object.sections[section_index];
                let address = input.out_secs[placement.out_sec].addr
                    + placement.offset
                    + (symbol.n_value - input_section.addr);
                self.push_symbol(
                    name,
                    N_SECT,
                    output_section_number(input, placement.out_sec),
                    address,
                );
            }
        }
    }

    fn write_defined_symbols<'names>(&mut self, input: &SymtabInputs<'data, 'names>) {
        for (object_index, object) in input.objects.iter().enumerate() {
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                    continue;
                }
                let section_index = object.sym_sect[symbol_index] as usize;
                if symbol.is_weak_def()
                    && !matches!(
                        input.globals.get(object.sym_name(symbol)),
                        Some(&Def::Section { obj, sect, value })
                            if obj == object_index
                                && sect == section_index
                                && value == symbol.n_value
                    )
                {
                    continue;
                }
                let Some(placement) = input.placements[object_index]
                    .get(section_index)
                    .copied()
                    .flatten()
                else {
                    continue;
                };
                let input_section = &object.sections[section_index];
                let address = input.out_secs[placement.out_sec].addr
                    + placement.offset
                    + (symbol.n_value - input_section.addr);
                let name = object.sym_name(symbol);
                let output_section = output_section_number(input, placement.out_sec);
                self.defined_at.insert(name, (output_section, address));
                if is_exported(input, name) {
                    self.push_symbol(name, N_SECT | N_EXT, output_section, address);
                }
            }
        }
    }

    fn write_common_symbols<'names>(&mut self, input: &SymtabInputs<'data, 'names>) {
        for (name, address, section) in input.common_syms {
            self.defined_at
                .insert(name.as_slice(), (*section, *address));
            self.push_symbol(name, N_SECT | N_EXT, *section, *address);
        }
    }

    fn write_header_symbol(&mut self, name: &[u8], section: u8, address: u64, external: bool) {
        self.nlists.push(Nlist64 {
            n_strx: intern(&mut self.strtab, &mut self.interned, name),
            n_type: N_SECT | if external { N_EXT } else { 0 },
            n_sect: section,
            n_desc: REFERENCED_DYNAMICALLY,
            n_value: address,
        });
    }

    fn write_aliases(&mut self, aliases: &'data [(String, String)]) {
        let mut pending: Vec<(&str, &str)> = aliases
            .iter()
            .map(|(real, alias)| (real.as_str(), alias.as_str()))
            .collect();
        while !pending.is_empty() {
            let mut next = Vec::new();
            let mut progressed = false;
            for (real, alias) in pending {
                if let Some(&(section, address)) = self.defined_at.get(real.as_bytes()) {
                    self.push_symbol(alias.as_bytes(), N_SECT | N_EXT, section, address);
                    self.defined_at.insert(alias.as_bytes(), (section, address));
                    progressed = true;
                } else {
                    next.push((real, alias));
                }
            }
            if !progressed {
                break;
            }
            pending = next;
        }
    }

    fn write_imports(
        &mut self,
        imports: &[Vec<u8>],
        import_ordinals: &FxHashMap<Vec<u8>, i64>,
    ) -> FxHashMap<Vec<u8>, u32> {
        let mut import_index = FxHashMap::default();
        for name in imports {
            let n_strx = self.strtab.len() as u32;
            self.strtab.extend_from_slice(name);
            self.strtab.push(0);
            let ordinal = match import_ordinals.get(name).copied().unwrap_or(0) {
                value if value >= 1 => value as u16,
                _ => 0xfe,
            };
            import_index.insert(name.clone(), self.nlists.len() as u32);
            self.nlists.push(Nlist64 {
                n_strx,
                n_type: N_UNDF | N_EXT,
                n_sect: 0,
                n_desc: ordinal << 8,
                n_value: 0,
            });
        }
        import_index
    }
}

fn output_section_number(input: &SymtabInputs<'_, '_>, output_section: usize) -> u8 {
    out_sec_number(input.sec_order, output_section) as u8
}

fn is_temporary_name(name: &[u8]) -> bool {
    name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l")
}

fn is_exported(input: &SymtabInputs<'_, '_>, name: &[u8]) -> bool {
    let name = std::str::from_utf8(name).unwrap_or_default();
    if input
        .unexported
        .is_some_and(|patterns| matches_symbol_pattern(patterns, name))
    {
        return false;
    }
    input
        .exported
        .is_none_or(|patterns| matches_symbol_pattern(patterns, name))
}

fn matches_symbol_pattern(patterns: &[String], name: &str) -> bool {
    patterns
        .iter()
        .any(|pattern| match pattern.strip_suffix('*') {
            Some(prefix) => name.starts_with(prefix),
            None => name == pattern,
        })
}

fn translate_input_address(
    input: &SymtabInputs<'_, '_>,
    object_index: usize,
    value: u64,
) -> Option<(u8, u64)> {
    let object = &input.objects[object_index];
    for (section_index, section) in object.sections.iter().enumerate() {
        let end = section.addr + section.size;
        if value < section.addr || (value >= end && section.size != 0) {
            continue;
        }
        let placement = input.placements[object_index]
            .get(section_index)
            .copied()
            .flatten()?;
        return Some((
            output_section_number(input, placement.out_sec),
            input.out_secs[placement.out_sec].addr + placement.offset + (value - section.addr),
        ));
    }
    None
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_name_interning_handles_hash_collisions() {
        let mut strtab = vec![0];
        let mut names = InternedNames::default();

        assert_eq!(intern_hashed(&mut strtab, &mut names, b"first", 7), 1);
        assert_eq!(intern_hashed(&mut strtab, &mut names, b"second", 7), 7);
        assert_eq!(intern_hashed(&mut strtab, &mut names, b"first", 7), 1);
        assert_eq!(intern_hashed(&mut strtab, &mut names, b"second", 7), 7);
        assert_eq!(strtab, b"\0first\0second\0");
    }
}
