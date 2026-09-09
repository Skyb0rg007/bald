//! Mach-O output emission: __unwind_info conversion, the output
//! symbol table, and the header/load-command writer.

use anyhow::{Context, Result};
use rustc_hash::FxHashMap;

use bald_macho::{
    N_EXT, N_FUN, N_GSYM, N_OSO, N_SECT, N_SO, N_UNDF, Nlist64, REFERENCED_DYNAMICALLY,
    S_ATTR_PURE_INSTRUCTIONS,
};
use bald_macho_commands::out_sec_number;
use bald_macho_core::{Def, MachoPlacements, OutSec, matches_symbol_pattern};
use bald_macho_ids::{
    AtomId, DylibOrdinal, InputSectionId, InputSymbolId, ObjectId, OutputSectionId, OutputSymbolId,
    SymbolId,
};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};

/// One offset per distinct name in the string table.
#[derive(Default)]
struct InternedNames {
    primary: FxHashMap<u64, u64>,
    collisions: Vec<NameCollision>,
}

#[repr(C)]
#[derive(Clone, Copy)]
struct NameCollision {
    hash: u64,
    offset: u32,
    len: u32,
}

const _: [(); 16] = [(); std::mem::size_of::<NameCollision>()];

fn intern(strtab: &mut Vec<u8>, names: &mut InternedNames, name: &[u8]) -> Result<u32> {
    if name.is_empty() {
        return Ok(0);
    }
    intern_hashed(strtab, names, name, bald_macho_names::name_hash(name))
}

fn intern_hashed(
    strtab: &mut Vec<u8>,
    names: &mut InternedNames,
    name: &[u8],
    hash: u64,
) -> Result<u32> {
    if let Some(&packed) = names.primary.get(&hash) {
        let offset = u32::try_from(packed & u64::from(u32::MAX))
            .expect("masked string-table offset fits u32");
        let len = u32::try_from(packed >> 32).expect("packed name length fits u32");
        let start = usize::try_from(offset).context("Mach-O string-table offset exceeds usize")?;
        let len = usize::try_from(len).context("Mach-O symbol-name length exceeds usize")?;
        if strtab[start..start + len] == *name {
            return Ok(offset);
        }
        for collision in &names.collisions {
            let start = usize::try_from(collision.offset)
                .context("Mach-O string-table offset exceeds usize")?;
            let len = usize::try_from(collision.len)
                .context("Mach-O symbol-name length exceeds usize")?;
            if collision.hash == hash && strtab[start..start + len] == *name {
                return Ok(collision.offset);
            }
        }
    }
    let offset = u32::try_from(strtab.len()).context("Mach-O string table exceeds 4 GiB")?;
    let name_len = u32::try_from(name.len()).context("Mach-O symbol name exceeds 4 GiB")?;
    let new_size = strtab
        .len()
        .checked_add(name.len())
        .and_then(|size| size.checked_add(1))
        .context("Mach-O string-table size overflows usize")?;
    u32::try_from(new_size).context("Mach-O string table exceeds 4 GiB")?;
    strtab.extend_from_slice(name);
    strtab.push(0);
    let packed = (u64::from(name_len) << 32) | u64::from(offset);
    match names.primary.entry(hash) {
        std::collections::hash_map::Entry::Vacant(slot) => {
            slot.insert(packed);
        }
        std::collections::hash_map::Entry::Occupied(_) => {
            names.collisions.push(NameCollision {
                hash,
                offset,
                len: name_len,
            });
        }
    }
    Ok(offset)
}

pub struct SymtabInputs<'a> {
    pub out_secs: &'a [OutSec],
    pub sec_order: &'a [OutputSectionId],
    pub placements: &'a MachoPlacements,
    pub objects: &'a [MachoObject<'a>],
    pub names: &'a NameTable,
    pub object_names: &'a ObjectNames,
    pub common_syms: &'a [(NameId, u64, u8)],
    pub import_syms: &'a [NameId],
    pub import_ordinal: &'a FxHashMap<NameId, DylibOrdinal>,
    pub globals: &'a FxHashMap<NameId, Def>,
    pub dylib: bool,
    pub base: u64,
    pub discard_locals: bool,
    // Emit a debug map (N_SO/N_OSO/N_FUN stabs) for objects carrying DWARF.
    pub debug_map: bool,
    pub ast_paths: &'a [String],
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
    pub import_index: FxHashMap<NameId, OutputSymbolId>,
    pub nlocal: u32,
    pub ndef: u32,
}

pub fn build_symtab(input: &SymtabInputs<'_>) -> Result<BuiltSymtab> {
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
        .map(|index| output_section_number(input, OutputSectionId::from_usize_unchecked(index)))
        .transpose()?
        .unwrap_or(1);
    let header_is_local = !is_exported(input, header_name);

    builder.write_debug_map(input)?;
    builder.write_local_symbols(input)?;
    if header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, false)?;
    }
    let nlocal = u32::try_from(builder.nlists.len()).context("too many local Mach-O symbols")?;

    builder.write_defined_symbols(input)?;
    builder.write_common_symbols(input)?;
    if !header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, true)?;
    }
    builder.write_aliases(input.aliases)?;
    let defined_end =
        u32::try_from(builder.nlists.len()).context("too many defined Mach-O symbols")?;
    let ndef = defined_end
        .checked_sub(nlocal)
        .context("Mach-O defined-symbol range precedes locals")?;
    let import_index =
        builder.write_imports(input.import_syms, input.import_ordinal, input.names)?;

    Ok(BuiltSymtab {
        nlists: builder.nlists,
        strtab: builder.strtab,
        import_index,
        nlocal,
        ndef,
    })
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

    fn push_symbol(&mut self, name: &[u8], n_type: u8, n_sect: u8, n_value: u64) -> Result<()> {
        let n_strx = intern(&mut self.strtab, &mut self.interned, name)?;
        self.nlists.push(Nlist64 {
            n_strx,
            n_type,
            n_sect,
            n_desc: 0,
            n_value,
        });
        Ok(())
    }

    fn intern_named(&mut self, names: &NameTable, name: NameId) -> Result<u32> {
        let bytes = names.get(name);
        if bytes.is_empty() {
            return Ok(0);
        }
        intern_hashed(
            &mut self.strtab,
            &mut self.interned,
            bytes,
            names.hash(name),
        )
    }

    fn push_named(
        &mut self,
        names: &NameTable,
        name: NameId,
        n_type: u8,
        n_sect: u8,
        n_value: u64,
    ) -> Result<()> {
        let n_strx = self.intern_named(names, name)?;
        self.nlists.push(Nlist64 {
            n_strx,
            n_type,
            n_sect,
            n_desc: 0,
            n_value,
        });
        Ok(())
    }

    fn write_debug_map(&mut self, input: &SymtabInputs<'data>) -> Result<()> {
        if !input.debug_map || input.discard_locals {
            return Ok(());
        }
        for path in input.ast_paths {
            let n_strx = intern(&mut self.strtab, &mut self.interned, path.as_bytes())?;
            self.nlists.push(Nlist64 {
                n_strx,
                n_type: bald_macho::N_AST,
                n_sect: 0,
                n_desc: 0,
                n_value: 0,
            });
        }
        let mut oso_paths = bald_macho_debug::OsoPathResolver::default();
        for (object_index, object) in input.objects.iter().enumerate() {
            let object_id = ObjectId::from_usize_unchecked(object_index);
            if object.symbols.iter().any(|symbol| symbol.is_stab()) {
                self.forward_debug_map(input, object_id, object)?;
            } else if object
                .sections
                .iter()
                .any(|section| section.segname == "__DWARF")
            {
                self.write_debug_object(input, object_id, object, &mut oso_paths)?;
            }
        }
        Ok(())
    }

    fn forward_debug_map(
        &mut self,
        input: &SymtabInputs<'data>,
        object_id: ObjectId,
        object: &'data MachoObject,
    ) -> Result<()> {
        for (symbol_index, symbol) in object
            .symbols
            .iter()
            .enumerate()
            .filter(|(_, symbol)| symbol.is_stab())
        {
            let name = object.sym_name(symbol);
            let mut output = *symbol;
            output.n_strx = self.intern_named(
                input.names,
                input
                    .object_names
                    .get(InputSymbolId::from_indices_unchecked(
                        object_id.index(),
                        symbol_index,
                    )),
            )?;
            match symbol.n_type {
                N_SO | N_OSO | bald_macho::N_AST => {}
                N_FUN if name.is_empty() => {}
                _ => {
                    let Some((section, address)) =
                        translate_input_address(input, object_id, symbol.n_value)?
                    else {
                        continue;
                    };
                    output.n_sect = section;
                    output.n_value = address;
                }
            }
            self.nlists.push(output);
        }
        Ok(())
    }

    fn write_debug_object(
        &mut self,
        input: &SymtabInputs<'data>,
        object_id: ObjectId,
        object: &'data MachoObject,
        oso_paths: &mut bald_macho_debug::OsoPathResolver,
    ) -> Result<()> {
        let source =
            bald_macho_debug::dwarf_source_path(object).unwrap_or_else(|| object.name.clone());
        self.push_symbol(source.as_bytes(), N_SO, 0, 0)?;

        let object_path = oso_paths
            .resolve(&object.name)
            .with_context(|| format!("cannot resolve debug object path {}", object.name))?;
        let n_strx = intern(&mut self.strtab, &mut self.interned, object_path.as_bytes())?;
        self.nlists.push(Nlist64 {
            n_strx,
            n_type: N_OSO,
            n_sect: 0,
            n_desc: 1,
            n_value: 0,
        });

        let mut symbols_by_section: FxHashMap<InputSectionId, Vec<(u64, SymbolId)>> =
            FxHashMap::default();
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() {
                continue;
            }
            let name = object.sym_name(symbol);
            if is_temporary_name(name) {
                continue;
            }
            let symbol_id = SymbolId::from_usize_unchecked(symbol_index);
            symbols_by_section
                .entry(object.sym_sect[symbol_id.index()])
                .or_default()
                .push((symbol.n_value, symbol_id));
        }

        let mut sections: Vec<InputSectionId> = symbols_by_section.keys().copied().collect();
        sections.sort_unstable();
        for section_index in sections {
            let symbols = symbols_by_section
                .remove(&section_index)
                .unwrap_or_default();
            self.write_debug_section(input, object_id, object, section_index, symbols)?;
        }
        self.push_symbol(b"", N_SO, 1, 0)?;
        Ok(())
    }

    fn write_debug_section(
        &mut self,
        input: &SymtabInputs<'data>,
        object_id: ObjectId,
        object: &'data MachoObject,
        section_id: InputSectionId,
        mut symbols: Vec<(u64, SymbolId)>,
    ) -> Result<()> {
        let section_index = section_id.index();
        let Some(input_section) = object.sections.get(section_index) else {
            return Ok(());
        };
        let Some(placement) = input.placements.get(AtomId::new(object_id, section_id)) else {
            return Ok(());
        };
        symbols.sort_unstable();
        let is_code = input_section.flags & S_ATTR_PURE_INSTRUCTIONS != 0;
        for (position, &(value, symbol_id)) in symbols.iter().enumerate() {
            let symbol = &object.symbols[symbol_id.index()];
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
                    .map(|&(next, _)| next)
                    .unwrap_or(input_section.addr + input_section.size);
                self.push_named(input.names, name, N_FUN, output_section, address)?;
                self.push_symbol(b"", N_FUN, 0, end.saturating_sub(value))?;
            } else if symbol.is_ext() {
                self.push_named(input.names, name, N_GSYM, output_section, address)?;
            }
        }
        Ok(())
    }

    fn write_local_symbols(&mut self, input: &SymtabInputs<'data>) -> Result<()> {
        if input.discard_locals {
            return Ok(());
        }
        for (object_index, object) in input.objects.iter().enumerate() {
            let object_id = ObjectId::from_usize_unchecked(object_index);
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() || !symbol.is_defined_sect() {
                    continue;
                }
                let name = object.sym_name(symbol);
                if (symbol.is_ext() && is_exported(input, name)) || is_temporary_name(name) {
                    continue;
                }
                let section_id = object.sym_sect[symbol_index];
                let section_index = section_id.index();
                let Some(placement) = input.placements.get(AtomId::new(object_id, section_id))
                else {
                    continue;
                };
                let input_section = &object.sections[section_index];
                let address = input.out_secs[placement.out_sec.index()].addr
                    + placement.offset
                    + (symbol.n_value - input_section.addr);
                self.push_named(
                    input.names,
                    input
                        .object_names
                        .get(InputSymbolId::from_indices_unchecked(
                            object_index,
                            symbol_index,
                        )),
                    N_SECT,
                    output_section_number(input, placement.out_sec)?,
                    address,
                )?;
            }
        }
        Ok(())
    }

    fn write_defined_symbols(&mut self, input: &SymtabInputs<'data>) -> Result<()> {
        for (object_index, object) in input.objects.iter().enumerate() {
            let object_id = ObjectId::from_usize_unchecked(object_index);
            for (symbol_index, symbol) in object.symbols.iter().enumerate() {
                if symbol.is_stab() || !symbol.is_ext() || !symbol.is_defined_sect() {
                    continue;
                }
                let section_id = object.sym_sect[symbol_index];
                let section_index = section_id.index();
                if symbol.is_weak_def()
                    && !matches!(
                        input
                            .globals
                            .get(&input
                                .object_names
                                .get(InputSymbolId::new(
                                    object_id,
                                    SymbolId::from_usize_unchecked(symbol_index),
                                ))),
                        Some(&Def::Section { obj, sect, value })
                            if obj == object_id
                                && sect == section_id
                                && value == symbol.n_value
                    )
                {
                    continue;
                }
                let Some(placement) = input.placements.get(AtomId::new(object_id, section_id))
                else {
                    continue;
                };
                let input_section = &object.sections[section_index];
                let address = input.out_secs[placement.out_sec.index()].addr
                    + placement.offset
                    + (symbol.n_value - input_section.addr);
                let name = object.sym_name(symbol);
                let output_section = output_section_number(input, placement.out_sec)?;
                // Only alias emission needs the name-to-address map.
                if !input.aliases.is_empty() {
                    self.defined_at.insert(name, (output_section, address));
                }
                if is_exported(input, name) {
                    self.push_named(
                        input.names,
                        input
                            .object_names
                            .get(InputSymbolId::from_indices_unchecked(
                                object_index,
                                symbol_index,
                            )),
                        N_SECT | N_EXT,
                        output_section,
                        address,
                    )?;
                }
            }
        }
        Ok(())
    }

    fn write_common_symbols(&mut self, input: &SymtabInputs<'data>) -> Result<()> {
        for (name, address, section) in input.common_syms {
            let bytes = &input.names[*name];
            if !input.aliases.is_empty() {
                self.defined_at.insert(bytes, (*section, *address));
            }
            self.push_named(input.names, *name, N_SECT | N_EXT, *section, *address)?;
        }
        Ok(())
    }

    fn write_header_symbol(
        &mut self,
        name: &[u8],
        section: u8,
        address: u64,
        external: bool,
    ) -> Result<()> {
        self.nlists.push(Nlist64 {
            n_strx: intern(&mut self.strtab, &mut self.interned, name)?,
            n_type: N_SECT | if external { N_EXT } else { 0 },
            n_sect: section,
            n_desc: REFERENCED_DYNAMICALLY,
            n_value: address,
        });
        Ok(())
    }

    fn write_aliases(&mut self, aliases: &'data [(String, String)]) -> Result<()> {
        let mut pending: Vec<(&str, &str)> = aliases
            .iter()
            .map(|(real, alias)| (real.as_str(), alias.as_str()))
            .collect();
        while !pending.is_empty() {
            let mut next = Vec::new();
            let mut progressed = false;
            for (real, alias) in pending {
                if let Some(&(section, address)) = self.defined_at.get(real.as_bytes()) {
                    self.push_symbol(alias.as_bytes(), N_SECT | N_EXT, section, address)?;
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
        Ok(())
    }

    fn write_imports(
        &mut self,
        imports: &[NameId],
        import_ordinals: &FxHashMap<NameId, DylibOrdinal>,
        names: &NameTable,
    ) -> Result<FxHashMap<NameId, OutputSymbolId>> {
        let mut import_index = FxHashMap::default();
        for &name in imports {
            let bytes = &names[name];
            let n_strx =
                u32::try_from(self.strtab.len()).context("Mach-O string table exceeds 4 GiB")?;
            let new_size = self
                .strtab
                .len()
                .checked_add(bytes.len())
                .and_then(|size| size.checked_add(1))
                .context("Mach-O string-table size overflows usize")?;
            u32::try_from(new_size).context("Mach-O string table exceeds 4 GiB")?;
            self.strtab.extend_from_slice(bytes);
            self.strtab.push(0);
            let ordinal = match import_ordinals
                .get(&name)
                .copied()
                .unwrap_or(DylibOrdinal::SELF)
                .raw()
            {
                value if value >= 1 => u16::try_from(value)
                    .context("Mach-O import ordinal exceeds the n_desc field")?,
                _ => 0xfe,
            };
            import_index.insert(
                name,
                OutputSymbolId::try_from_index(self.nlists.len())
                    .context("too many Mach-O symbols")?,
            );
            self.nlists.push(Nlist64 {
                n_strx,
                n_type: N_UNDF | N_EXT,
                n_sect: 0,
                n_desc: ordinal << 8,
                n_value: 0,
            });
        }
        Ok(import_index)
    }
}

fn output_section_number(input: &SymtabInputs<'_>, output_section: OutputSectionId) -> Result<u8> {
    u8::try_from(out_sec_number(input.sec_order, output_section))
        .context("Mach-O section number exceeds u8")
}

fn is_temporary_name(name: &[u8]) -> bool {
    name.is_empty() || name.starts_with(b"L") || name.starts_with(b"l")
}

fn is_exported(input: &SymtabInputs<'_>, name: &[u8]) -> bool {
    if input
        .unexported
        .is_some_and(|patterns| matches_symbol_pattern(name, patterns))
    {
        return false;
    }
    input
        .exported
        .is_none_or(|patterns| matches_symbol_pattern(name, patterns))
}

fn translate_input_address(
    input: &SymtabInputs<'_>,
    object_id: ObjectId,
    value: u64,
) -> Result<Option<(u8, u64)>> {
    let object = &input.objects[object_id.index()];
    for (section_index, section) in object.sections.iter().enumerate() {
        let end = section
            .addr
            .checked_add(section.size)
            .context("Mach-O input section address range overflows u64")?;
        if value < section.addr || (value >= end && section.size != 0) {
            continue;
        }
        let Some(placement) = input.placements.get(AtomId::new(
            object_id,
            InputSectionId::from_usize_unchecked(section_index),
        )) else {
            return Ok(None);
        };
        let output = input
            .out_secs
            .get(placement.out_sec.index())
            .context("Mach-O placement references a missing output section")?;
        let address = output
            .addr
            .checked_add(placement.offset)
            .and_then(|address| address.checked_add(value - section.addr))
            .context("Mach-O translated symbol address overflows u64")?;
        return Ok(Some((
            output_section_number(input, placement.out_sec)?,
            address,
        )));
    }
    Ok(None)
}
#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn symbol_name_interning_handles_hash_collisions() {
        let mut strtab = vec![0];
        let mut names = InternedNames::default();

        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"first", 7).unwrap(),
            1
        );
        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"second", 7).unwrap(),
            7
        );
        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"first", 7).unwrap(),
            1
        );
        assert_eq!(
            intern_hashed(&mut strtab, &mut names, b"second", 7).unwrap(),
            7
        );
        assert_eq!(strtab, b"\0first\0second\0");
    }

    #[test]
    fn cached_and_raw_names_share_string_offsets_in_either_order() {
        let mut names = NameTable::default();
        let first = names.intern_unchecked(b"_first");
        let second = names.intern_unchecked(b"_second");
        let empty = names.intern_unchecked(b"");
        let mut builder = SymtabBuilder::new();
        builder.push_symbol(b"_first", N_SECT, 1, 0).unwrap();
        builder.push_named(&names, first, N_SECT, 1, 0).unwrap();
        builder.push_named(&names, second, N_SECT, 1, 0).unwrap();
        builder.push_symbol(b"_second", N_SECT, 1, 0).unwrap();
        builder.push_named(&names, empty, N_FUN, 0, 0).unwrap();
        let offsets: Vec<_> = builder.nlists.iter().map(|symbol| symbol.n_strx).collect();
        assert_eq!(offsets, [1, 1, 8, 8, 0]);
        assert_eq!(builder.strtab, b"\0_first\0_second\0");
    }
}
