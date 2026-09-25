//! Mach-O output emission: __unwind_info conversion, the output
//! symbol table, and the header/load-command writer.

use anyhow::{Context, Result};
use rustc_hash::{FxHashMap, FxHashSet};

use bald_macho::{N_EXT, N_SECT, N_UNDF, Nlist64, REFERENCED_DYNAMICALLY};
use bald_macho_commands::out_sec_number;
use bald_macho_core::{Def, MachoPlacements, OutSec, matches_symbol_pattern};
use bald_macho_ids::{
    AtomId, DylibOrdinal, InputSectionId, ObjectId, OutputSectionId, OutputSymbolId,
};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, NameTable, ObjectNames};

mod records;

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
    intern_hashed(strtab, names, name, bald_name_table::hash_bytes(name))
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

/// Strings `emit` has placed but not yet copied: their offsets run on from
/// the committed table, in order, so a lookup is a binary search.
struct Pending<'s> {
    committed: usize,
    end: usize,
    strings: Vec<(u32, &'s [u8])>,
}

impl<'s> Pending<'s> {
    fn bytes<'t>(&'t self, strtab: &'t [u8], offset: usize, len: usize) -> &'t [u8] {
        if offset < self.committed {
            return &strtab[offset..offset + len];
        }
        let index = self
            .strings
            .binary_search_by_key(&(offset as u32), |&(start, _)| start)
            .expect("a pending offset names a pending string");
        self.strings[index].1
    }
}

/// `intern_hashed`, placing a new string after the pending ones instead of
/// copying it now: the same offsets, in the same order.
fn intern_deferred<'s>(
    strtab: &[u8],
    names: &mut InternedNames,
    pending: &mut Pending<'s>,
    name: &'s [u8],
    hash: u64,
    record: bool,
) -> Result<u32> {
    if let Some(&packed) = names.primary.get(&hash) {
        let offset = (packed & u64::from(u32::MAX)) as usize;
        let len = (packed >> 32) as usize;
        if pending.bytes(strtab, offset, len) == name {
            return Ok(offset as u32);
        }
        for collision in &names.collisions {
            if collision.hash == hash
                && pending.bytes(strtab, collision.offset as usize, collision.len as usize) == name
            {
                return Ok(collision.offset);
            }
        }
    }
    let offset = u32::try_from(pending.end).context("Mach-O string table exceeds 4 GiB")?;
    let name_len = u32::try_from(name.len()).context("Mach-O symbol name exceeds 4 GiB")?;
    let end = (pending.end)
        .checked_add(name.len() + 1)
        .context("Mach-O string-table size overflows usize")?;
    u32::try_from(end).context("Mach-O string table exceeds 4 GiB")?;
    pending.end = end;
    pending.strings.push((offset, name));
    if !record {
        return Ok(offset);
    }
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

/// Copy the pending strings, each NUL-terminated, onto the end of `strtab`
/// on several threads: they are contiguous, and on a debug link they are
/// most of a 76 MB table.
fn commit_pending(strtab: &mut Vec<u8>, pending: Pending<'_>) {
    use rayon::prelude::*;
    use std::mem::MaybeUninit;
    let added = pending.end - pending.committed;
    strtab.reserve(added);
    let base = strtab.len();
    let spare = &mut strtab.spare_capacity_mut()[..added];
    let shared = bald_parallel_write::SharedMut::new(spare);
    pending.strings.par_chunks(4096).for_each(|chunk| {
        for &(offset, bytes) in chunk {
            let start = offset as usize - base;
            // SAFETY: pending strings tile `base..pending.end` exactly, each
            // with its NUL, and every one belongs to a single chunk.
            let destination = unsafe { shared.range(start..start + bytes.len() + 1) };
            for (slot, &byte) in destination.iter_mut().zip(bytes) {
                *slot = MaybeUninit::new(byte);
            }
            destination[bytes.len()] = MaybeUninit::new(0);
        }
    });
    // SAFETY: every byte of `base..pending.end` was written above.
    unsafe { strtab.set_len(pending.end) };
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
    /// Weak names resolution found hidden; see `symbols::Plan::hidden_weak`.
    pub hidden_weak: &'a FxHashSet<NameId>,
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

    // Local and defined symbols' events are gathered while the debug map's
    // are placed: they read only the inputs, and placing is mostly serial.
    let debug_events = if input.debug_map && !input.discard_locals {
        Some(records::per_object(
            input,
            bald_macho_debug::OsoPathResolver::default,
            |oso_paths, object_id, object| records::debug_map(input, oso_paths, object_id, object),
        )?)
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
    if header_is_local {
        builder.write_header_symbol(header_name, text_section, input.base, false)?;
    }
    let nlocal = u32::try_from(builder.nlists.len()).context("too many local Mach-O symbols")?;

    builder.emit(input.names, defined_events)?;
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
    /// String-table offset of each name already interned, by `NameId`; zero
    /// until then (a nonempty name never lands at offset zero).
    named: Vec<u32>,
    defined_at: FxHashMap<&'data [u8], (u8, u64)>,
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
        let offset = intern_hashed(
            &mut self.strtab,
            &mut self.interned,
            bytes,
            names.hash(name),
        )?;
        if self.named.len() <= name.index() {
            self.named.resize(names.len().max(name.index() + 1), 0);
        }
        self.named[name.index()] = offset;
        Ok(offset)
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

    fn write_debug_map(
        &mut self,
        input: &SymtabInputs<'data>,
        events: Option<Vec<Vec<records::Event<'data>>>>,
    ) -> Result<()> {
        let Some(events) = events else {
            return Ok(());
        };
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
        self.emit(input.names, events)
    }

    /// Intern and append each object's events in object order. Names are
    /// placed in order but copied into the table afterwards, in parallel.
    fn emit(&mut self, names: &NameTable, events: Vec<Vec<records::Event<'data>>>) -> Result<()> {
        let count = events.iter().map(Vec::len).sum();
        self.nlists.reserve(count);
        self.interned.primary.reserve(count);
        // Every distinct name, NUL-terminated, bounds the symbol names the
        // table can hold; the slack covers debug-map paths. Reserve once.
        let bound = names.name_bytes() + names.len() + (1 << 20);
        if self.strtab.capacity() < bound {
            self.strtab.reserve(bound - self.strtab.len());
        }
        if self.named.len() < names.len() {
            self.named.resize(names.len(), 0);
        }
        let mut pending = Pending {
            committed: self.strtab.len(),
            end: self.strtab.len(),
            strings: Vec::new(),
        };
        for event in events.iter().flatten() {
            match event {
                records::Event::Symbol {
                    name,
                    n_type,
                    n_sect,
                    n_desc,
                    n_value,
                } => {
                    let n_strx = self.intern_pending(names, name, &mut pending)?;
                    self.nlists.push(Nlist64 {
                        n_strx,
                        n_type: *n_type,
                        n_sect: *n_sect,
                        n_desc: *n_desc,
                        n_value: *n_value,
                    });
                }
                records::Event::Intern(name) => {
                    self.intern_pending(names, name, &mut pending)?;
                }
                records::Event::Defined(name, section, address) => {
                    self.defined_at.insert(name, (*section, *address));
                }
            }
        }
        commit_pending(&mut self.strtab, pending);
        Ok(())
    }

    fn intern_pending<'s>(
        &mut self,
        names: &'s NameTable,
        name: &'s records::Name<'_>,
        pending: &mut Pending<'s>,
    ) -> Result<u32> {
        let (bytes, hash) = match name {
            records::Name::Bytes(bytes) => (*bytes, bald_name_table::hash_bytes(bytes)),
            records::Name::Owned(text) => (
                text.as_bytes(),
                bald_name_table::hash_bytes(text.as_bytes()),
            ),
            records::Name::Named(id) => {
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
                // but not recorded, which kept a map of every symbol name.
                let offset = intern_deferred(
                    &self.strtab,
                    &mut self.interned,
                    pending,
                    bytes,
                    names.hash(*id),
                    false,
                )?;
                self.named[id.index()] = offset;
                return Ok(offset);
            }
        };
        if bytes.is_empty() {
            return Ok(0);
        }
        intern_deferred(&self.strtab, &mut self.interned, pending, bytes, hash, true)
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
    use bald_macho::N_FUN;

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
