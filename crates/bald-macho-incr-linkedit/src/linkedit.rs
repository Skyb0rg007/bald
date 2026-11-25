//! Rebuild incremental LINKEDIT in dyld's standard table order. The overlay
//! writes and hashes only changed pages.

use bald_macho_ids::{ObjectId, OutputSectionId};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::Overlay;
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_slots::{ImportSlots, NewSlots};
use bald_macho_incr_state::StateView;
use bald_macho_types::{N_STAB, N_TYPE, Nlist64};
use bald_symbol_pattern::bytes::BytePattern;
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs::File;

const N_SO: u8 = 0x64;
const N_OSO: u8 = 0x66;
const N_SECT: u8 = 0xe;
const N_ABS: u8 = 0x2;
const INDIRECT_FLAGS: u32 = 0xC000_0000;

/// The new fixups: a chained-fixups blob, or the classic rebase and bind
/// streams.
pub enum Dyld {
    Chained(Vec<u8>),
    Classic { rebase: Vec<u8>, bind: Vec<u8>, weak_bind: Vec<u8> },
}

/// The link's symbol-table options, as the full link applied them.
#[derive(Clone, Copy)]
pub struct SymbolOptions<'a> {
    /// See `bald_macho_core::OutputKind::header_symbol`.
    pub header_symbol: &'static [u8],
    pub discard_locals: bool,
    pub debug_map: bool,
    pub oso_prefix: Option<&'a str>,
    pub exported: Option<&'a [BytePattern]>,
    pub unexported: Option<&'a [BytePattern]>,
    /// `-alias` pairs, (real name, alias).
    pub aliases: &'a [(String, String)],
}

/// Where the rebuilt link-edit data ends, 16-aligned: the signature
/// goes there.
pub struct Tail {
    pub code_limit: u64,
    /// How much of the string table now holds names.
    pub strings_used: u64,
}

/// What a debug map spells an object as: `N_OSO` by its absolute path.
fn resolved(name: &str, prefix: Option<&str>) -> Vec<u8> {
    let mut name = bald_macho_debug::OsoPathResolver::default()
        .resolve(name)
        .unwrap_or_else(|_| bald_input_file_name::restore(name.as_bytes()).into_owned());
    bald_macho_debug::strip_oso_prefix(&mut name, prefix);
    name
}

/// The NUL-terminated string at file offset `at`.
fn string_at(file: &File, overlay: &mut Overlay<'_, '_>, limit: u64, at: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = at;
    loop {
        let len = (256u64).min(limit.checked_sub(offset)?);
        if len == 0 {
            return Some(out);
        }
        // Peeked, so that reading a name loads no page into the overlay.
        let chunk = if offset + len <= overlay.limit() {
            overlay.peek(offset, len as usize)?
        } else {
            OutputImage::read_at(file, offset, len as usize)?
        };
        if let Some(end) = chunk.iter().position(|&byte| byte == 0) {
            out.extend_from_slice(&chunk[..end]);
            return Some(out);
        }
        out.extend_from_slice(&chunk);
        offset += len;
    }
}

fn read_string(file: &File, map: Option<&[u8]>, at: u64, limit: u64) -> Option<Vec<u8>> {
    if let Some(bytes) = map.and_then(|map| map.get(usize::try_from(at).ok()?..usize::try_from(limit).ok()?)) {
        let end = bytes.iter().position(|&byte| byte == 0).unwrap_or(bytes.len());
        return Some(bytes[..end].to_vec());
    }
    let mut out = Vec::new();
    let mut offset = at;
    while offset < limit {
        let len = 256u64.min(limit - offset) as usize;
        let chunk = OutputImage::read_at(file, offset, len)?;
        if let Some(end) = chunk.iter().position(|&byte| byte == 0) {
            out.extend_from_slice(&chunk[..end]);
            return Some(out);
        }
        out.extend_from_slice(&chunk);
        offset += len as u64;
    }
    Some(out)
}

fn decode_uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    bald_binary_read::leb128::read_uleb128(bytes, at).ok()
}

#[expect(clippy::too_many_arguments)]
pub fn rebuild(
    file: &File,
    image: &OutputImage,
    overlay: &mut Overlay<'_, '_>,
    mini: &Mini,
    state: &StateView<'_>,
    renamed: &[(String, String)],
    dyld: &Dyld,
    options: SymbolOptions<'_>,
    slots: &[NewSlots],
    new_exports: Option<&[u8]>,
    strengths: &FxHashMap<String, bool>,
    weak_def_imports: &FxHashSet<Vec<u8>>,
    providers: &FxHashMap<String, i64>,
    uses: &FxHashMap<usize, (i64, i64)>,
) -> Result<Tail, String> {
    let base = image.base();
    let symtab = image.symtab;
    let string_end = u64::from(symtab.stroff) + u64::from(symtab.strsize);
    overlay.set_limit(u64::MAX);
    let old_ranges = &mini.old_ranges;
    let freed = bald_macho_incr_image::ranges::Ranges::new(old_ranges);
    let in_old = |address: u64| freed.contains(address);

    let mapped = overlay.map();
    let map = mapped.as_deref().map(|map| &map[..]);
    let (symoff, symbols_len) = (symtab.symoff as usize, symtab.nsyms as usize * 16);
    let read;
    let raw = match map.and_then(|map| map.get(symoff..symoff.checked_add(symbols_len)?)) {
        Some(raw) => raw,
        None => {
            read = OutputImage::read_at(file, u64::from(symtab.symoff), symbols_len)
                .ok_or("the symbol table cannot be read")?;
            &read
        }
    };
    let symbols: Vec<Nlist64> = (raw.as_chunks::<16>().0.par_iter())
        .map(|bytes| Nlist64 {
            n_strx: u32::from_le_bytes(bytes[..4].try_into().unwrap_or_default()),
            n_type: bytes[4],
            n_sect: bytes[5],
            n_desc: u16::from_le_bytes(bytes[6..8].try_into().unwrap_or_default()),
            n_value: u64::from_le_bytes(bytes[8..].try_into().unwrap_or_default()),
        })
        .collect();
    let used = match u32::try_from(state.strings_used) {
        Ok(used) if used != 0 && used <= symtab.strsize => used,
        _ => {
            let last = symbols.iter().map(|symbol| symbol.n_strx).max().unwrap_or(0);
            let at = u64::from(symtab.stroff) + u64::from(last);
            let name = read_string(file, map, at, string_end).ok_or("the string table cannot be read")?;
            (last + name.len() as u32 + 1).min(symtab.strsize)
        }
    };
    let dysymtab = image.dysymtab;
    let (nlocal, ndef) = (dysymtab.nlocal as usize, dysymtab.ndef as usize);
    let string = |overlay: &mut Overlay<'_, '_>, strx: u32| -> Option<Vec<u8>> {
        string_at(file, overlay, string_end, u64::from(symtab.stroff) + u64::from(strx))
    };

    let dropped: FxHashSet<Vec<u8>> = (mini.old.iter().chain(&mini.removed))
        .filter(|&&index| index < state.object_count())
        .map(|&index| resolved(state.object_name(index), options.oso_prefix))
        .collect();
    let paths: FxHashMap<Vec<u8>, Vec<u8>> = (renamed.iter())
        .map(|(old, new)| (resolved(old, options.oso_prefix), resolved(new, options.oso_prefix)))
        .collect();
    let raw_names: FxHashMap<Vec<u8>, Vec<u8>> = renamed
        .iter()
        .map(|(old, new)| {
            (
                bald_input_file_name::restore(old.as_bytes()).into_owned(),
                bald_input_file_name::restore(new.as_bytes()).into_owned(),
            )
        })
        .collect();
    // Each debug-map group's object path, read up front and in parallel:
    // there is one per object, and each is a separate read of the file.
    let oso: Vec<usize> =
        (1..nlocal).filter(|&index| symbols[index].n_type == N_OSO && symbols[index - 1].n_type == N_SO).collect();
    let oso_paths: FxHashMap<usize, Vec<u8>> = {
        (oso.par_iter())
            .map(|&index| {
                let at = u64::from(symtab.stroff) + u64::from(symbols[index].n_strx);
                let path = read_string(file, map, at, string_end).ok_or("a debug-map path cannot be read")?;
                Ok((index, path))
            })
            .collect::<Result<_, String>>()?
    };
    // Absolute definitions and public thunks can lie outside their object's
    // physical atom ranges. Replace their old symbols by name as well.
    let mut absolute: FxHashSet<&[u8]> = (mini.old.iter().chain(&mini.removed))
        .flat_map(|&object| state.defines(object))
        .map(|index| state.global_at(index))
        .filter(|global| {
            global.flags & (bald_macho_incr_state::GlobalState::ABSOLUTE | bald_macho_incr_state::GlobalState::THUNK)
                != 0
        })
        .map(|global| global.name.as_bytes())
        .collect();
    bald_macho_aliases::expand_names(&mut absolute, options.aliases);
    let stale = |symbol: &Nlist64, overlay: &mut Overlay<'_, '_>| -> Result<bool, String> {
        Ok(match symbol.n_type & N_TYPE {
            N_SECT if in_old(symbol.n_value) => true,
            N_ABS | N_SECT
                if !absolute.is_empty()
                    && symbol.n_type & (bald_macho_types::N_EXT | bald_macho_types::N_PEXT) != 0 =>
            {
                let name = string(overlay, symbol.n_strx).ok_or("a name cannot be read")?;
                absolute.contains(name.as_slice())
            }
            _ => false,
        })
    };
    let mut offsets: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
    let mut locals = Vec::with_capacity(nlocal);
    let mut dropping = false;
    for index in 0..nlocal {
        let symbol = symbols[index];
        if symbol.n_type == N_SO && symbol.n_strx == 0 {
            // A group's closing N_SO, whose name is empty.
            if !std::mem::take(&mut dropping) {
                locals.push(symbol);
            }
            continue;
        }
        if symbol.n_type == N_SO
            && let Some(path) = oso_paths.get(&(index + 1))
        {
            dropping = dropped.contains(path);
            // An unchanged object that was renamed keeps its group, which
            // now names it so: its N_OSO by path, and an N_SO naming the
            // object itself when its DWARF names no source.
            if !dropping && let Some(new) = rename_path(path, &paths) {
                let next = symbols[index + 1];
                write_string(overlay, u64::from(symtab.stroff) + u64::from(next.n_strx), &new)?;
                let name = string(overlay, symbol.n_strx).ok_or("a debug-map name cannot be read")?;
                rename(overlay, &symbol, &name, &raw_names, symtab.stroff)?;
            }
        }
        if !dropping && !(symbol.n_type & N_STAB == 0 && stale(&symbol, overlay)?) {
            locals.push(symbol);
        } else {
            offsets.entry(string(overlay, symbol.n_strx).ok_or("a name cannot be read")?).or_insert(symbol.n_strx);
        }
    }
    let mut defined = Vec::with_capacity(ndef);
    for symbol in &symbols[nlocal..nlocal + ndef] {
        if !stale(symbol, overlay)? {
            defined.push(*symbol);
        } else {
            offsets.entry(string(overlay, symbol.n_strx).ok_or("a name cannot be read")?).or_insert(symbol.n_strx);
        }
    }
    let mut undefined = symbols[nlocal + ndef..].to_vec();

    // The changed objects' entries, as the full link writes them, with
    // their names appended to the string table.
    let sec_order: Vec<OutputSectionId> = (image.sections.iter())
        .filter_map(|section| {
            (mini.out_secs.iter())
                .position(|out| out.segname == section.segname && out.sectname == section.sectname)
                .or_else(|| {
                    (0..state.section_count()).find(|&index| {
                        let old = state.section(index);
                        old.segname == section.segname && old.sectname == section.sectname
                    })
                })
                .map(OutputSectionId::from_usize_unchecked)
        })
        .collect();
    let input = bald_macho_write_inputs::SymtabInputs {
        folded: None,
        out_secs: &mini.out_secs,
        sec_order: &sec_order,
        placements: &mini.placements,
        objects: &mini.objects,
        names: &mini.names,
        object_names: &mini.object_names,
        common_syms: &[],
        import_syms: &[],
        import_ordinal: &mini.import_ordinal,
        weak_imports: &mini.weak_imports,
        weak_def_imports: &FxHashSet::default(),
        objc_stubs: &FxHashMap::default(),
        globals: &mini.globals,
        hidden_weak: &mini.hidden_weak,
        header_symbol: options.header_symbol,
        base,
        discard_locals: options.discard_locals,
        debug_map: options.debug_map,
        ast_paths: &[],
        exported: options.exported,
        unexported: options.unexported,
        aliases: options.aliases,
        oso_prefix: options.oso_prefix,
        local_symbols: None,
    };
    // Reuse discarded symbols' names: appending them again shifts every
    // signature hash, turning a sparse patch into a complete signature write.
    let mut appended: Vec<u8> = Vec::new();
    let mut intern = |name: Vec<u8>| -> u32 {
        if name.is_empty() {
            return 0;
        }
        *offsets.entry(name).or_insert_with_key(|name| {
            let offset = used + appended.len() as u32;
            appended.extend_from_slice(name);
            appended.push(0);
            offset
        })
    };
    let (mut new_maps, mut new_locals) = (Vec::new(), Vec::new());
    // An alias of a changed object's name is defined where that name is.
    let mut alias_targets: FxHashMap<Vec<u8>, Nlist64> = FxHashMap::default();
    let built: Vec<bald_macho_write::ObjectSymbols> = {
        (0..mini.objects.len())
            .into_par_iter()
            .map(|object| bald_macho_write::object_symbols(&input, ObjectId::from_usize_unchecked(object)))
            .collect::<Result<_, _>>()
            .map_err(|error| error.to_string())?
    };
    let public = bald_macho_incr_refs::public_entries(
        &mini.names,
        mini.thunks.iter().map(|thunk| (thunk.name, thunk.at)),
        options.aliases,
    );
    let retarget = |name: &[u8], symbol: &mut Nlist64| {
        if let Some(&at) = public.get(name) {
            symbol.n_value = at;
            if let Some(section) =
                image.sections.iter().find(|section| section.addr <= at && at < section.addr + section.size)
            {
                symbol.n_sect = section.number;
            }
        }
    };
    for built in built {
        alias_targets.extend(built.alias_targets.into_iter().map(|(name, mut symbol)| {
            retarget(&name, &mut symbol);
            (name, symbol)
        }));
        for (target, entries) in
            [(&mut new_maps, built.debug_map), (&mut new_locals, built.locals), (&mut defined, built.defined)]
        {
            for (name, mut symbol) in entries {
                if symbol.n_type & bald_macho_types::N_TYPE == bald_macho_types::N_SECT {
                    retarget(&name, &mut symbol);
                }
                symbol.n_strx = intern(name);
                target.push(symbol);
            }
        }
    }
    let mut selectors = slots.iter().filter_map(NewSlots::objc);
    if let Some(first) = selectors.next() {
        // Incremental selector stubs all allocate from __TEXT,__text reserve.
        let number = image
            .sections
            .iter()
            .find(|section| first.stub >= section.addr && first.stub - section.addr < section.size)
            .ok_or("new Objective-C stub has no section")?
            .number;
        for added in std::iter::once(first).chain(selectors) {
            new_locals.push(Nlist64 {
                n_strx: intern(added.name.clone()),
                n_type: N_SECT,
                n_sect: number,
                n_desc: 0,
                n_value: added.stub,
            });
        }
    }
    let exported_index = options.exported.map(bald_symbol_pattern::bytes::PatternSet::new);
    let unexported_index = options.unexported.map(bald_symbol_pattern::bytes::PatternSet::new);
    for (name, mut symbol) in bald_macho_aliases::collect(
        options.aliases,
        |name| alias_targets.get(name).copied(),
        |name| {
            exported_index.as_ref().is_none_or(|p| p.matches(name))
                && !unexported_index.as_ref().is_some_and(|p| p.matches(name))
        },
        options.discard_locals,
    ) {
        symbol.n_strx = intern(name.to_vec());
        if symbol.n_type & bald_macho_types::N_EXT == 0 {
            new_locals.push(symbol);
        } else {
            defined.push(symbol);
        }
    }
    let mut undefined_index: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
    // Imports the changed objects use that may have no symbol: new ones,
    // bound only from data, and ones no object used before.
    let unnamed: Vec<(Vec<u8>, i64, bool)> = (mini.imports.names.iter())
        .filter_map(|&name| {
            if mini.imports.objc_stub.contains_key(&name) {
                return None;
            }
            let bytes = mini.names.get(name);
            let text = std::str::from_utf8(bytes).ok()?;
            let known = state.import_index(text).is_some_and(|index| state.import_users(index) != 0);
            let ordinal = mini.import_ordinal.get(&name)?.raw();
            (!known).then(|| (bytes.to_vec(), ordinal, mini.weak_imports.contains(&name)))
        })
        .collect();
    if !unnamed.is_empty() || !strengths.is_empty() || slots.iter().any(|slot| slot.import().is_some()) {
        for (index, symbol) in undefined.iter_mut().enumerate() {
            let name = string(overlay, symbol.n_strx).ok_or("an import's name cannot be read")?;
            if let Some(&weak) = std::str::from_utf8(&name).ok().and_then(|name| strengths.get(name)) {
                symbol.n_desc = (symbol.n_desc & !bald_macho_types::N_WEAK_REF)
                    | if weak { bald_macho_types::N_WEAK_REF } else { 0 };
            }
            undefined_index.insert(name, index as u32);
        }
    }
    // An import the image recorded may have no symbol yet, when nothing
    // live referred to it: it gets one as a new import does.
    let missing: Vec<&ImportSlots> =
        (slots.iter().filter_map(NewSlots::import)).filter(|slot| !undefined_index.contains_key(&slot.name)).collect();
    let missing: Vec<(Vec<u8>, i64, bool)> =
        (missing.into_iter()).map(|slot| (slot.name.clone(), slot.ordinal, slot.weak)).chain(unnamed).collect();
    for (name, ordinal, weak) in missing {
        if undefined_index.contains_key(&name) {
            continue;
        }
        // Weak lookup belongs to the chained fixup, not n_desc: the full
        // symbol table keeps the actual provider's ordinal, or flat lookup.
        let flat = u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default()) & 0x80 == 0;
        let ordinal = if ordinal == -3 && flat {
            i64::from(bald_macho_types::BIND_SPECIAL_DYLIB_FLAT_LOOKUP)
        } else if ordinal == -3 {
            let text = std::str::from_utf8(&name).map_err(|_| "a weak import's name is invalid")?;
            providers
                .get(text)
                .copied()
                .or_else(|| state.import(text).map(|import| import.ordinal))
                .filter(|&provider| provider > 0)
                .ok_or("a weak import has no authenticated provider ordinal")?
        } else {
            ordinal
        };
        // As the full link writes it: a dylib's, -bundle_loader's
        // (EXECUTABLE_ORDINAL for BIND_SPECIAL_DYLIB_MAIN_EXECUTABLE), else flat lookup.
        let ordinal = match ordinal {
            1.. => u16::try_from(ordinal)
                .ok()
                .filter(|&ordinal| ordinal <= 0xff)
                .ok_or("a new import's dylib ordinal does not fit")?,
            -1 => 0xff,
            _ => 0xfe,
        };
        let weak_definition = weak_def_imports.contains(&name);
        undefined_index.insert(name.clone(), undefined.len() as u32);
        undefined.push(Nlist64 {
            n_strx: intern(name),
            n_type: bald_macho_types::N_EXT,
            n_sect: 0,
            n_desc: (ordinal << 8)
                | if weak { bald_macho_types::N_WEAK_REF } else { 0 }
                | if weak_definition { 0x80 } else { 0 },
            n_value: 0,
        });
    }
    locals.extend(new_maps);
    locals.extend(new_locals);
    let new_nlocal = locals.len() as u32;
    let new_ndef = defined.len() as u32;
    let all: Vec<&Nlist64> = locals.iter().chain(&defined).chain(&undefined).collect();
    let mut table = vec![0u8; all.len() * 16];
    (table.as_chunks_mut::<16>().0.par_iter_mut()).zip(&all).for_each(|(entry, symbol)| {
        entry[..4].copy_from_slice(&symbol.n_strx.to_le_bytes());
        (entry[4], entry[5]) = (symbol.n_type, symbol.n_sect);
        entry[6..8].copy_from_slice(&symbol.n_desc.to_le_bytes());
        entry[8..].copy_from_slice(&symbol.n_value.to_le_bytes());
    });
    // Flat weak bindings use ordinal -2, so their retained coalescing policy
    // comes from N_REF_TO_WEAK, not the chained weak-lookup ordinal -3.
    let retain_flat_weak = state.has_weak_dylib_exports
        && u32::from_le_bytes(image.head[24..28].try_into().unwrap_or_default()) & 0x10080 == 0x10000;
    // The first live flat weak import marks the header.
    for symbol in if retain_flat_weak { all } else { Vec::new() } {
        if symbol.n_type & (N_TYPE | N_STAB) == 0 && symbol.n_desc & 0x80 != 0 && symbol.n_strx < used {
            let name = string(overlay, symbol.n_strx).ok_or("a weak import's name cannot be read")?;
            let live = std::str::from_utf8(&name)
                .ok()
                .and_then(|name| state.import_index(name))
                .is_some_and(|index| i64::from(state.import_users(index)) + uses.get(&index).map_or(0, |d| d.0) > 0);
            if live {
                let flags = overlay.read(24, 4).ok_or("the Mach-O header cannot be read")?;
                let flags = u32::from_le_bytes(flags.try_into().unwrap()) | 0x10000;
                overlay.write(24, &flags.to_le_bytes()).ok_or("the weak-binding header cannot be updated")?;
                break;
            }
        }
    }
    // The indirect table names undefined symbols by index, which moved.
    let old_undef = (nlocal + ndef) as u32;
    let new_undef = new_nlocal + new_ndef;
    let indirect =
        OutputImage::read_at(file, u64::from(dysymtab.indirect_offset), dysymtab.indirect_count as usize * 4)
            .ok_or("the indirect symbol table cannot be read")?;
    // Defined GOT entries move with their symbols too. Existing names retain
    // their string offsets, including names recycled for changed definitions.
    let defined_indices = std::cell::LazyCell::new(|| {
        defined
            .iter()
            .enumerate()
            .map(|(index, symbol)| (symbol.n_strx, new_nlocal + index as u32))
            .collect::<FxHashMap<_, _>>()
    });
    let mut indirect: Vec<u32> = (indirect.as_chunks::<4>().0.iter())
        .map(|bytes| {
            let entry = u32::from_le_bytes(*bytes);
            if entry & INDIRECT_FLAGS != 0 {
                Some(entry)
            } else if entry >= old_undef {
                entry.checked_sub(old_undef)?.checked_add(new_undef)
            } else {
                defined_indices.get(&symbols.get(entry as usize)?.n_strx).copied()
            }
        })
        .collect::<Option<_>>()
        .ok_or("an indirect symbol entry lost its definition")?;
    // The new stub and GOT entries name their imports.
    let table_of = |name: &str| image.sections.iter().find(|section| section.sectname == name);
    for slot in slots.iter().filter_map(NewSlots::import) {
        let symbol = undefined_index.get(&slot.name).ok_or("a new import's symbol is missing")? + new_undef;
        for (address, table, width) in
            [(slot.stub, "__stubs", image.arch.stub_size() as u64), (slot.got.new.then_some(slot.got.at), "__got", 8)]
        {
            let (Some(address), Some(section)) = (address, table_of(table)) else {
                continue;
            };
            let entry = section.reserved1 as usize + ((address - section.addr) / width) as usize;
            *indirect.get_mut(entry).ok_or("a new entry lies past the indirect symbol table")? = symbol;
        }
    }
    let indirect: Vec<u8> = indirect.iter().flat_map(|entry| entry.to_le_bytes()).collect();
    // Function starts: the changed objects' old functions out, new ones in.
    let blob = |data: bald_macho_incr_image::image::LinkeditData| {
        OutputImage::read_at(file, u64::from(data.offset), data.size as usize).unwrap_or_default()
    };
    let starts_blob = blob(image.function_starts);
    let mut starts = Vec::new();
    let (mut at, mut address) = (0, 0u64);
    while at < starts_blob.len() {
        let delta = decode_uleb(&starts_blob, &mut at).ok_or("bad function starts")?;
        if delta == 0 {
            break;
        }
        address += delta;
        if !in_old(base + address) {
            starts.push(address);
        }
    }
    for (object_index, object) in mini.objects.iter().enumerate() {
        for (symbol_index, symbol) in object.symbols.iter().enumerate() {
            if symbol.is_stab() || !symbol.is_defined_sect() || object.sym_name(symbol).starts_with(b"L") {
                continue;
            }
            let atom = object.sym_sect[symbol_index];
            let Some(placement) =
                mini.placements.get(bald_macho_ids::AtomId::new(ObjectId::from_usize_unchecked(object_index), atom))
            else {
                continue;
            };
            let section = &mini.out_secs[placement.out_sec.index()];
            let input = &object.sections[atom.index()];
            // An empty atom starts no function (see the full writer's twin).
            if section.flags & bald_macho_types::S_ATTR_PURE_INSTRUCTIONS == 0 || input.size == 0 {
                continue;
            }
            starts.push(section.addr + placement.offset + (symbol.n_value - input.addr) - base);
        }
    }
    let function_starts =
        if image.function_starts.command == 0 { Vec::new() } else { bald_macho_dyld::encode_function_starts(starts) };
    // Keep untouched entries, then map changed inputs through their current
    // atom placements using exactly the full writer's translation.
    let dic_blob = blob(image.data_in_code);
    let old_files: Vec<(u64, u64)> = (old_ranges.iter())
        .filter_map(|&(from, to)| image.file_offset(from).map(|at| (at, at + (to - from))))
        .collect();
    let old_files = bald_macho_incr_image::ranges::Ranges::new(&old_files);
    let mut data_in_code: Vec<u8> = (dic_blob.as_chunks::<8>().0.iter())
        .filter(|entry| {
            let offset = u64::from(u32::from_le_bytes(entry[..4].try_into().unwrap_or_default()));
            !old_files.contains(offset)
        })
        .flatten()
        .copied()
        .collect();
    let added = bald_macho_finish_emit::data_in_code(&mini.objects, &mini.placements, &mini.out_secs);
    if !added.is_empty() {
        data_in_code.extend(added);
        data_in_code.as_chunks_mut::<8>().0.sort_unstable_by_key(|entry| {
            (
                u32::from_le_bytes(entry[..4].try_into().unwrap()),
                u16::from_le_bytes(entry[4..6].try_into().unwrap()),
                u16::from_le_bytes(entry[6..].try_into().unwrap()),
            )
        });
    }
    // The export trie: the patch's new one, else the image's, read only to
    // move it.
    let (exports_old, exports_len_old) = export_trie(image);
    let exports_len = new_exports.map_or(exports_len_old, <[u8]>::len);

    let (rebase, bind, chained, weak_bind): (&[u8], &[u8], &[u8], &[u8]) = match dyld {
        Dyld::Chained(chained) => (&[], &[], chained, &[]),
        Dyld::Classic { rebase, bind, weak_bind } => (rebase, bind, &[], weak_bind),
    };

    // An unchanged trie is borrowed from the old image, to stay in place.
    let (map, read);
    let at = usize::try_from(exports_old).ok().and_then(|at| Some((at, at.checked_add(exports_len)?)));
    let exports = match new_exports {
        Some(trie) => trie,
        None => match (overlay.map(), at) {
            (Some(mapped), Some((at, end))) if end <= mapped.len() => {
                map = mapped;
                &map[at..end]
            }
            _ => {
                read = OutputImage::read_at(file, exports_old, exports_len).ok_or("the export trie cannot be read")?;
                &read
            }
        },
    };
    crate::rewrite::rebuild(
        image,
        overlay,
        &bald_macho_linkedit::LinkeditPayload {
            rebase,
            bind,
            weak_bind,
            chained,
            export: exports,
            function_starts: &function_starts,
            data_in_code: &data_in_code,
            symtab: &table,
            indirect: &indirect,
            strtab: &[],
        },
        (used as usize, &appended, new_exports.is_none()),
        [new_nlocal, new_ndef, undefined.len() as u32],
    )
}

/// The image's export trie: its file offset and size.
pub fn export_trie(image: &OutputImage) -> (u64, usize) {
    match image.dyld_info {
        Some(info) => (u64::from(info.export.0), info.export.1 as usize),
        None => (u64::from(image.exports.offset), image.exports.size as usize),
    }
}

/// `path` under a renamed object's new path: the whole name, or an archive's
/// path before its member.
fn rename_path(path: &[u8], renamed: &FxHashMap<Vec<u8>, Vec<u8>>) -> Option<Vec<u8>> {
    if let Some(new) = renamed.get(path) {
        return Some(new.clone());
    }
    let at = path.iter().position(|&b| b == b'(')?;
    let new = renamed.get(&path[..at])?;
    Some([new.as_slice(), &path[at..]].concat())
}

/// Rename the raw object-name N_SO alongside its N_OSO group.
fn rename(
    overlay: &mut Overlay<'_, '_>,
    symbol: &Nlist64,
    name: &[u8],
    raw: &FxHashMap<Vec<u8>, Vec<u8>>,
    stroff: u32,
) -> Result<(), String> {
    match rename_path(name, raw) {
        Some(new) => write_string(overlay, u64::from(stroff) + u64::from(symbol.n_strx), &new),
        None => Ok(()),
    }
}

/// Rewrite a string of the old table in place, which must keep its length:
/// a debug-map rename that changes it is refused.
pub fn write_string(overlay: &mut Overlay<'_, '_>, at: u64, bytes: &[u8]) -> Result<(), String> {
    let old = (overlay.read(at, bytes.len() + 1)).ok_or("a debug-map path cannot be read")?;
    if old.iter().position(|&byte| byte == 0) != Some(bytes.len()) {
        return Err("a rename changes a debug map path's length".into());
    }
    overlay.write(at, bytes).ok_or_else(|| "a debug-map path cannot be written".into())
}

#[cfg(test)]
mod tests {
    use super::decode_uleb;

    /// Severity: crash (debug) / wrong-output (release).
    /// Reference: a ULEB128 holds at most 64 payload bits; LLVM's
    /// `decodeULEB128` and bald's shared `bald_binary_read::leb128` reject
    /// longer or wider encodings. `decode_uleb` (crates/bald-macho-incr-linkedit/
    /// src/linkedit.rs), which reads the previous output's LC_FUNCTION_STARTS,
    /// keeps shifting: an eleventh byte shifts by 70 ("attempt to shift left
    /// with overflow" in debug builds, a silently wrapped value in release),
    /// and tenth-byte payload bits past bit 63 are dropped.
    #[test]
    fn function_start_uleb_rejects_encodings_wider_than_u64() {
        let mut long = [0x80u8; 11];
        long[10] = 0;
        assert_eq!(decode_uleb(&long, &mut 0), None);
        let mut wide = [0xffu8; 10];
        wide[9] = 0x02;
        assert_eq!(decode_uleb(&wide, &mut 0), None);
        let mut max = [0xffu8; 10];
        max[9] = 0x01;
        assert_eq!(decode_uleb(&max, &mut 0), Some(u64::MAX));
    }
}
