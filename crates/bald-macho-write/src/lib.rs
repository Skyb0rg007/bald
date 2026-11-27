use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_macho_write_inputs::{SymtabInputs, View};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_macho_commands::out_sec_number;
use bald_macho_ids::{DylibOrdinal, ObjectId, OutputSectionId, OutputSymbolId};
use bald_macho_names::{NameId, NameTable};
use bald_macho_types::{
    BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE, N_ABS, N_EXT, N_PEXT, N_SECT, N_UNDF, N_WEAK_REF, Nlist64,
    REFERENCED_DYNAMICALLY,
};

mod records;
use bald_macho_symtab_events::{Event, Name};

use bald_macho_strtab::{InternedNames, Pending, commit_pending, intern, intern_deferred, intern_hashed};

pub struct BuiltSymtab {
    pub nlists: Vec<Nlist64>,
    pub strtab: Vec<u8>,
    pub import_index: FxHashMap<NameId, OutputSymbolId>,
    pub nlocal: u32,
    pub ndef: u32,
}

pub fn build_symtab(input: &SymtabInputs<'_>) -> Result<BuiltSymtab> {
    let input = &View::new(input);
    let mut builder = SymtabBuilder::new();
    let header_name = input.header_symbol;
    let text_section = input
        .out_secs
        .iter()
        .position(|section| section.segment() == bald_macho_types::Segment::Text && section.sectname == "__text")
        .map(|index| output_section_number(input, OutputSectionId::from_usize_unchecked(index)))
        .transpose()?
        .unwrap_or(0);
    let header_is_local = header_name != b"__mh_execute_header" || !is_exported(input, header_name);

    // Local and defined symbols' events are gathered while the debug map's
    // are placed: they read only the inputs, and placing is mostly serial.
    let debug_events = if input.debug_map {
        let common_owners = input.common_syms.iter().map(|s| (s.name, s.object)).collect();
        Some(records::per_object(input, bald_macho_debug::OsoPathResolver::default, |oso_paths, object_id, object| {
            records::debug_map(input, &common_owners, oso_paths, object_id, object)
        })?)
    } else {
        None
    };
    let (debug_map, later) = rayon::join(
        || builder.write_debug_map(input, debug_events),
        || -> Result<_> {
            let locals = (!input.discard_locals)
                .then(|| {
                    records::per_object(
                        input,
                        || (),
                        |(), object_id, object| records::local_symbols(input, object_id, object),
                    )
                })
                .transpose()?;
            let defined = records::per_object(
                input,
                || (),
                |(), object_id, object| records::defined_symbols(input, object_id, object),
            )?;
            Ok((locals, defined))
        },
    );
    debug_map?;
    let (local_events, defined_events) = later?;
    if let Some(events) = local_events {
        builder.emit(input.names, events)?;
    }
    // Selector stubs are linker-defined private symbols, independent of the
    // undefined selector names in the input objects.
    let mut objc: Vec<_> = input.objc_stubs.iter().collect();
    objc.sort_unstable_by_key(|(_, address)| **address);
    if let Some(&(_, &first)) = objc.first() {
        // All selector stubs share their synthesized output section. Find its
        // number once, rather than scanning all sections for every selector.
        let section = input
            .out_secs
            .iter()
            .position(|s| first >= s.addr && first - s.addr < s.size)
            .context("Objective-C stub has no output section")?;
        let number = output_section_number(input, OutputSectionId::from_usize_unchecked(section))?;
        for (&name, &address) in objc {
            builder.nlists.push(Nlist64 {
                n_strx: intern(&mut builder.strtab, &mut builder.interned, &input.names[name])?,
                n_type: N_SECT,
                n_sect: number,
                n_desc: 0,
                n_value: address,
            });
        }
    }
    if header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, false)?;
    }
    builder.write_common_symbols(input, true)?;
    let mut nlocal =
        u32::try_from(builder.nlists.len()).map_err(|e| int_context(e, "too many local Mach-O symbols"))?;

    builder.emit(input.names, defined_events)?;
    builder.write_common_symbols(input, false)?;
    if !header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, true)?;
    }
    builder.write_aliases(input, &mut nlocal)?;
    let defined_end =
        u32::try_from(builder.nlists.len()).map_err(|e| int_context(e, "too many defined Mach-O symbols"))?;
    let ndef = defined_end.checked_sub(nlocal).context("Mach-O defined-symbol range precedes locals")?;
    let import_index = builder.write_imports(
        input.import_syms,
        input.import_ordinal,
        input.weak_imports,
        input.weak_def_imports,
        input.names,
    )?;

    Ok(BuiltSymtab { nlists: builder.nlists, strtab: builder.strtab, import_index, nlocal, ndef })
}

struct SymtabBuilder<'data> {
    nlists: Vec<Nlist64>,
    strtab: Vec<u8>,
    interned: InternedNames,
    /// String-table offset of each name already interned, by `NameId`; zero
    /// until then (a nonempty name never lands at offset zero).
    named: Vec<u32>,
    defined_at: FxHashMap<&'data [u8], Nlist64>,
}

impl<'data> SymtabBuilder<'data> {
    fn new() -> Self {
        Self {
            nlists: Vec::new(),
            strtab: vec![0],
            interned: InternedNames::default(),
            named: Vec::new(),
            defined_at: FxHashMap::default(),
        }
    }

    fn push_symbol(&mut self, name: &[u8], n_type: u8, n_sect: u8, n_value: u64) -> Result<()> {
        let n_strx = intern(&mut self.strtab, &mut self.interned, name)?;
        self.nlists.push(Nlist64 { n_strx, n_type, n_sect, n_desc: 0, n_value });
        Ok(())
    }

    fn intern_named(&mut self, names: &NameTable, name: NameId) -> Result<u32> {
        // A name's first interning dedups its bytes against the whole table;
        // its later symbols reuse that offset without hashing or comparing.
        if let Some(&offset) = self.named.get(name.index())
            && offset != 0
        {
            return Ok(offset);
        }
        let bytes = names.get(name);
        if bytes.is_empty() {
            return Ok(0);
        }
        let offset = intern_hashed(&mut self.strtab, &mut self.interned, bytes, names.hash(name))?;
        if self.named.len() <= name.index() {
            self.named.resize(names.len().max(name.index() + 1), 0);
        }
        self.named[name.index()] = offset;
        Ok(offset)
    }

    fn write_debug_map(&mut self, input: &View<'_, 'data>, events: Option<Vec<Vec<Event<'data>>>>) -> Result<()> {
        let Some(events) = events else {
            return Ok(());
        };
        for path in input.ast_paths {
            self.push_symbol(path.as_bytes(), bald_macho_types::N_AST, 0, 0)?;
        }
        self.emit(input.names, events)
    }

    /// Intern and append each object's events in object order. Names are
    /// placed in order but copied into the table afterwards, in parallel.
    fn emit(&mut self, names: &NameTable, events: Vec<Vec<Event<'data>>>) -> Result<()> {
        let count = events.iter().map(Vec::len).sum();
        self.nlists.reserve(count);
        self.interned.reserve(count);
        // Every distinct name, NUL-terminated, bounds the symbol names the
        // table can hold; the slack covers debug-map paths. Reserve once.
        let bound = names.name_bytes() + names.len() + (1 << 20);
        if self.strtab.capacity() < bound {
            self.strtab.reserve(bound - self.strtab.len());
        }
        if self.named.len() < names.len() {
            self.named.resize(names.len(), 0);
        }
        let mut pending = Pending::new(self.strtab.len());
        for event in events.iter().flatten() {
            match event {
                Event::Symbol { name, n_type, n_sect, n_desc, n_value } => {
                    let n_strx = self.intern_pending(names, name, &mut pending)?;
                    self.nlists.push(Nlist64 {
                        n_strx,
                        n_type: *n_type,
                        n_sect: *n_sect,
                        n_desc: *n_desc,
                        n_value: *n_value,
                    });
                }
                Event::Intern(name) => {
                    self.intern_pending(names, name, &mut pending)?;
                }
                Event::Defined(name, definition) => {
                    self.defined_at.insert(name, *definition);
                }
            }
        }
        commit_pending(&mut self.strtab, pending);
        Ok(())
    }

    fn intern_pending<'s>(
        &mut self,
        names: &'s NameTable<'s>,
        name: &'s Name<'_>,
        pending: &mut Pending<'s>,
    ) -> Result<u32> {
        let (bytes, hash) = match name {
            Name::Bytes(bytes) => (*bytes, bald_name_table::hash_bytes(bytes)),
            Name::Owned(text) => (text.as_slice(), bald_name_table::hash_bytes(text)),
            Name::Named(id) => {
                let offset = self.named[id.index()];
                if offset != 0 {
                    return Ok(offset);
                }
                let bytes = names.get(*id);
                if bytes.is_empty() {
                    return Ok(0);
                }
                // The name table holds each name once, so no later name can
                // repeat this one: it is looked up, against earlier paths,
                // but not recorded.
                let offset = intern_deferred(&self.strtab, &mut self.interned, pending, bytes, names.hash(*id), false)?;
                self.named[id.index()] = offset;
                return Ok(offset);
            }
        };
        if bytes.is_empty() {
            return Ok(0);
        }
        intern_deferred(&self.strtab, &mut self.interned, pending, bytes, hash, true)
    }

    fn write_common_symbols(&mut self, input: &View<'_, 'data>, local: bool) -> Result<()> {
        use bald_macho_link_synthetics::common::{Visibility, records};
        let options = Visibility {
            local,
            discard_locals: input.discard_locals,
            local_symbols: input.local_symbols,
            exported: input.exported,
            unexported: input.unexported,
        };
        for (symbol, emit) in records(input.common_syms, input.names, options) {
            if !input.aliases.is_empty() {
                self.defined_at.insert(&input.names[symbol.name], symbol.record());
            }
            if emit {
                let mut record = symbol.record();
                record.n_type = N_SECT | if local { N_PEXT } else { N_EXT };
                record.n_strx = self.intern_named(input.names, symbol.name)?;
                self.nlists.push(record);
            }
        }
        Ok(())
    }

    fn write_header_symbol(&mut self, name: &[u8], section: u8, address: u64, external: bool) -> Result<()> {
        self.nlists.push(Nlist64 {
            n_strx: intern(&mut self.strtab, &mut self.interned, name)?,
            n_type: (if section == 0 { N_ABS } else { N_SECT }) | if external { N_EXT } else { 0 },
            n_sect: section,
            n_desc: REFERENCED_DYNAMICALLY,
            n_value: address,
        });
        Ok(())
    }

    fn write_aliases(&mut self, input: &View<'_, 'data>, nlocal: &mut u32) -> Result<()> {
        let aliases = bald_macho_aliases::collect(
            input.aliases,
            |name| self.defined_at.get(name).copied(),
            |name| is_exported(input, name),
            input.discard_locals,
        );
        let mut locals = Vec::new();
        for (name, mut symbol) in aliases {
            symbol.n_strx = intern(&mut self.strtab, &mut self.interned, name)?;
            if symbol.n_type & N_EXT == 0 {
                locals.push(symbol);
            } else {
                self.nlists.push(symbol);
            }
        }
        let added = locals.len();
        self.nlists.extend(locals);
        self.nlists[*nlocal as usize..].rotate_right(added);
        *nlocal += added as u32;
        Ok(())
    }

    fn write_imports(
        &mut self,
        imports: &[NameId],
        import_ordinals: &FxHashMap<NameId, DylibOrdinal>,
        weak_imports: &FxHashSet<NameId>,
        weak_def_imports: &FxHashSet<NameId>,
        names: &NameTable,
    ) -> Result<FxHashMap<NameId, OutputSymbolId>> {
        let mut import_index = FxHashMap::default();
        for &name in imports {
            let bytes = &names[name];
            let n_strx =
                u32::try_from(self.strtab.len()).map_err(|e| int_context(e, "Mach-O string table exceeds 4 GiB"))?;
            let new_size = self
                .strtab
                .len()
                .checked_add(bytes.len())
                .and_then(|size| size.checked_add(1))
                .context("Mach-O string-table size overflows usize")?;
            u32::try_from(new_size).map_err(|e| int_context(e, "Mach-O string table exceeds 4 GiB"))?;
            self.strtab.extend_from_slice(bytes);
            self.strtab.push(0);
            let ordinal = match import_ordinals.get(&name).copied().unwrap_or(DylibOrdinal::SELF).raw() {
                // n_desc holds an 8-bit ordinal and 0xfe/0xff are special, so
                // a dylib past MAX_LIBRARY_ORDINAL (0xfd) is named as
                // DYNAMIC_LOOKUP_ORDINAL here; dyld binds it from the fixups,
                // which carry the full ordinal.
                value @ 1..=0xfd => value as u16,
                value if value >= 1 => 0xfe,
                // `-bundle_loader`'s exports: EXECUTABLE_ORDINAL, as ld64 and
                // lld write it; anything else is DYNAMIC_LOOKUP_ORDINAL.
                value if value == i64::from(BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE) => 0xff,
                _ => 0xfe,
            };
            import_index
                .insert(name, OutputSymbolId::try_from_index(self.nlists.len()).context("too many Mach-O symbols")?);
            self.nlists.push(Nlist64 {
                n_strx,
                n_type: N_UNDF | N_EXT,
                n_sect: 0,
                n_desc: (ordinal << 8)
                    | if weak_imports.contains(&name) { N_WEAK_REF } else { 0 }
                    | if weak_def_imports.contains(&name) { 0x80 } else { 0 },
                n_value: 0,
            });
        }
        Ok(import_index)
    }
}

fn output_section_number(input: &View<'_, '_>, output_section: OutputSectionId) -> Result<u8> {
    u8::try_from(out_sec_number(input.sec_order, output_section))
        .map_err(|e| int_context(e, "Mach-O section number exceeds u8"))
}

fn is_exported(input: &View<'_, '_>, name: &[u8]) -> bool {
    input.policy.is_exported(name)
}

/// One object's share of the symbol table, as `build_symtab` writes it, each
/// entry with its name and `n_strx` unset. An incremental patch regenerates
/// a changed object's entries with this.
pub struct ObjectSymbols {
    pub debug_map: Vec<(Vec<u8>, Nlist64)>,
    pub locals: Vec<(Vec<u8>, Nlist64)>,
    pub defined: Vec<(Vec<u8>, Nlist64)>,
    /// Chosen definitions before export-list filtering, for alias reconstruction.
    pub alias_targets: Vec<(Vec<u8>, Nlist64)>,
}

pub fn object_symbols(input: &SymtabInputs<'_>, object_id: ObjectId) -> Result<ObjectSymbols> {
    let input = &View::new(input);
    let object = &input.objects[object_id.index()];
    let entries = |events: Vec<Event<'_>>| -> Vec<(Vec<u8>, Nlist64)> {
        (events.into_iter())
            .filter_map(|event| match event {
                Event::Symbol { name, n_type, n_sect, n_desc, n_value } => Some((
                    match name {
                        Name::Bytes(bytes) => bytes.to_vec(),
                        Name::Owned(text) => text,
                        Name::Named(id) => input.names.get(id).to_vec(),
                    },
                    Nlist64 { n_strx: 0, n_type, n_sect, n_desc, n_value },
                )),
                Event::Intern(_) | Event::Defined(..) => None,
            })
            .collect()
    };
    let debug_map = if input.debug_map {
        let mut paths = bald_macho_debug::OsoPathResolver::default();
        let common_owners = input.common_syms.iter().map(|s| (s.name, s.object)).collect();
        entries(records::debug_map(input, &common_owners, &mut paths, object_id, object)?)
    } else {
        Vec::new()
    };
    let locals =
        if input.discard_locals { Vec::new() } else { entries(records::local_symbols(input, object_id, object)?) };
    let definitions = records::defined_symbols(input, object_id, object)?;
    let alias_targets = if input.aliases.is_empty() {
        Vec::new()
    } else {
        definitions
            .iter()
            .filter_map(|event| match event {
                Event::Defined(name, symbol) => Some((name.to_vec(), *symbol)),
                Event::Symbol { .. } | Event::Intern(_) => None,
            })
            .collect()
    };
    Ok(ObjectSymbols { alias_targets, debug_map, locals, defined: entries(definitions) })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn import_ordinals_past_the_n_desc_byte_are_dynamic_lookup() {
        let mut names = NameTable::default();
        let ids: Vec<NameId> = [b"_a".as_slice(), b"_b", b"_c", b"_d", b"_e"]
            .into_iter()
            .map(|name| names.intern_unchecked(name))
            .collect();
        let ordinals: FxHashMap<NameId, DylibOrdinal> =
            ids.iter().zip([1, 0xfd, 0xfe, 0xff, 0x100]).map(|(&id, raw)| (id, DylibOrdinal::from_raw(raw))).collect();
        let mut builder = SymtabBuilder::new();
        builder.write_imports(&ids, &ordinals, &FxHashSet::default(), &FxHashSet::default(), &names).unwrap();
        let descs: Vec<u16> = builder.nlists.iter().map(|n| n.n_desc).collect();
        assert_eq!(descs, [0x0100, 0xfd00, 0xfe00, 0xfe00, 0xfe00]);
    }

    #[test]
    fn cached_and_raw_names_share_string_offsets_in_either_order() {
        let mut names = NameTable::default();
        let first = names.intern_unchecked(b"_first");
        let second = names.intern_unchecked(b"_second");
        let empty = names.intern_unchecked(b"");
        let mut builder = SymtabBuilder::new();
        builder.push_symbol(b"_first", N_SECT, 1, 0).unwrap();
        let first_cached = builder.intern_named(&names, first).unwrap();
        let second_cached = builder.intern_named(&names, second).unwrap();
        builder.push_symbol(b"_second", N_SECT, 1, 0).unwrap();
        let empty_cached = builder.intern_named(&names, empty).unwrap();
        let offsets = [builder.nlists[0].n_strx, first_cached, second_cached, builder.nlists[1].n_strx, empty_cached];
        assert_eq!(offsets, [1, 1, 8, 8, 0]);
        assert_eq!(builder.strtab, b"\0_first\0_second\0");
    }
}
