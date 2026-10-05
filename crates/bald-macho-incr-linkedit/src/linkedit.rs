//! Rebuild the link-edit data. The string table leads it in an incremental
//! image and is only appended to; everything after it is rewritten: the
//! chained fixups, export trie, function starts, data in code, the symbol
//! table with the changed objects' entries replaced, and the indirect table.

use bald_macho::{N_STAB, N_TYPE, Nlist64};
use bald_macho_ids::{ObjectId, OutputSectionId};
use bald_macho_incr_image::image::OutputImage;
use bald_macho_incr_image::overlay::{Overlay, PAGE};
use bald_macho_incr_place::place::Mini;
use bald_macho_incr_state::StateView;
use bald_macho_incr_tables::slots::NewSlots;
use rustc_hash::{FxHashMap, FxHashSet};
use std::fs::File;

const N_SO: u8 = 0x64;
const N_OSO: u8 = 0x66;
const N_SECT: u8 = 0xe;
const INDIRECT_FLAGS: u32 = 0xC000_0000;

/// The new fixups: a chained-fixups blob, or the classic rebase and bind
/// streams.
pub enum Dyld {
    Chained(Vec<u8>),
    Classic { rebase: Vec<u8>, bind: Vec<u8> },
}

/// The link's symbol-table options, as the full link applied them.
#[derive(Clone, Copy)]
pub struct SymbolOptions<'a> {
    pub dylib: bool,
    pub discard_locals: bool,
    pub debug_map: bool,
    pub exported: Option<&'a [String]>,
    pub unexported: Option<&'a [String]>,
}

/// The new link-edit data from `start`, a page boundary inside the old
/// string table, to the end of the file but for the signature.
pub struct Tail {
    pub start: u64,
    pub bytes: Vec<u8>,
    /// Where the signature goes: the end of `bytes`, 16-aligned.
    pub code_limit: u64,
}

/// What a debug map spells an object as: `N_OSO` by its absolute path.
fn resolved(name: &str) -> String {
    bald_macho_debug::OsoPathResolver::default()
        .resolve(name)
        .unwrap_or_else(|_| name.to_owned())
}

/// The NUL-terminated string at file offset `at`.
fn string_at(file: &File, overlay: &mut Overlay<'_>, limit: u64, at: u64) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut offset = at;
    loop {
        let len = (256u64).min(limit.checked_sub(offset)?);
        if len == 0 {
            return Some(out);
        }
        let chunk = if offset + len <= overlay_limit(overlay) {
            overlay.read(offset, len as usize)?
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

/// The NUL-terminated string at file offset `at`, read from the file.
fn read_string(file: &File, at: u64, limit: u64) -> Option<Vec<u8>> {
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

fn overlay_limit(overlay: &Overlay<'_>) -> u64 {
    overlay.limit()
}

fn decode_uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let mut value = 0u64;
    let mut shift = 0;
    loop {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
    }
}

#[allow(clippy::too_many_arguments)]
pub fn rebuild(
    file: &File,
    image: &OutputImage,
    overlay: &mut Overlay<'_>,
    mini: &Mini,
    state: &StateView<'_>,
    renamed: &[(String, String)],
    dyld: &Dyld,
    options: SymbolOptions<'_>,
    slots: &[NewSlots],
) -> Result<Tail, String> {
    let base = image.base();
    let symtab = image.symtab;
    let linkedit = image
        .segment("__LINKEDIT")
        .ok_or("the image has no __LINKEDIT")?;
    if u64::from(symtab.stroff) != linkedit.fileoff {
        return Err("the image's string table does not lead its link-edit data".into());
    }
    let string_end = u64::from(symtab.stroff) + u64::from(symtab.strsize);
    let start = string_end / PAGE * PAGE;
    let old_ranges = &mini.old_ranges;
    let freed = bald_macho_incr_image::ranges::Ranges::new(old_ranges);
    let in_old = |address: u64| freed.contains(address);

    let raw = OutputImage::read_at(file, u64::from(symtab.symoff), symtab.nsyms as usize * 16)
        .ok_or("the symbol table cannot be read")?;
    let symbols: Vec<Nlist64> = (raw.as_chunks::<16>().0.iter())
        .map(|bytes| Nlist64 {
            n_strx: u32::from_le_bytes(bytes[..4].try_into().unwrap_or_default()),
            n_type: bytes[4],
            n_sect: bytes[5],
            n_desc: u16::from_le_bytes(bytes[6..8].try_into().unwrap_or_default()),
            n_value: u64::from_le_bytes(bytes[8..].try_into().unwrap_or_default()),
        })
        .collect();
    let dysymtab = image.dysymtab;
    let (nlocal, ndef) = (dysymtab.nlocal as usize, dysymtab.ndef as usize);
    let string = |overlay: &mut Overlay<'_>, strx: u32| -> Option<Vec<u8>> {
        string_at(
            file,
            overlay,
            string_end,
            u64::from(symtab.stroff) + u64::from(strx),
        )
    };

    // The changed objects' debug-map groups go, by their object path.
    let dropped: FxHashSet<String> = (mini.old.iter())
        .map(|&index| resolved(state.object_name(index)))
        .collect();
    let paths: FxHashMap<String, String> = (renamed.iter())
        .map(|(old, new)| (resolved(old), resolved(new)))
        .collect();
    let raw_names: FxHashMap<&str, &str> = renamed
        .iter()
        .map(|(old, new)| (old.as_str(), new.as_str()))
        .collect();
    // Each debug-map group's object path, read up front and in parallel:
    // there is one per object, and each is a separate read of the file.
    let oso: Vec<usize> = (1..nlocal)
        .filter(|&index| symbols[index].n_type == N_OSO && symbols[index - 1].n_type == N_SO)
        .collect();
    let oso_paths: FxHashMap<usize, String> = {
        use rayon::prelude::*;
        (oso.par_iter())
            .map(|&index| {
                let at = u64::from(symtab.stroff) + u64::from(symbols[index].n_strx);
                let path =
                    read_string(file, at, string_end).ok_or("a debug-map path cannot be read")?;
                Ok((index, String::from_utf8_lossy(&path).into_owned()))
            })
            .collect::<Result<_, String>>()?
    };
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
                write_string(
                    overlay,
                    u64::from(symtab.stroff) + u64::from(next.n_strx),
                    new.as_bytes(),
                    start,
                )?;
                let name =
                    string(overlay, symbol.n_strx).ok_or("a debug-map name cannot be read")?;
                rename(
                    file,
                    overlay,
                    &mut Vec::new(),
                    start,
                    &symbol,
                    &name,
                    &raw_names,
                    symtab.stroff,
                )?;
            }
        }
        if !dropping
            && !(symbol.n_type & N_STAB == 0
                && symbol.n_type & N_TYPE == N_SECT
                && in_old(symbol.n_value))
        {
            locals.push(symbol);
        }
    }
    let mut defined: Vec<Nlist64> = (symbols[nlocal..nlocal + ndef].iter())
        .filter(|symbol| !(symbol.n_type & N_TYPE == N_SECT && in_old(symbol.n_value)))
        .copied()
        .collect();
    let mut undefined = symbols[nlocal + ndef..].to_vec();

    // The changed objects' entries, as the full link writes them, with
    // their names appended to the string table.
    let sec_order: Vec<OutputSectionId> = (image.sections.iter())
        .filter_map(|section| {
            (mini.out_secs.iter())
                .position(|out| out.segname == section.segname && out.sectname == section.sectname)
                .map(OutputSectionId::from_usize_unchecked)
        })
        .collect();
    let no_hidden = FxHashSet::default();
    let input = bald_macho_write::SymtabInputs {
        out_secs: &mini.out_secs,
        sec_order: &sec_order,
        placements: &mini.placements,
        objects: &mini.objects,
        names: &mini.names,
        object_names: &mini.object_names,
        common_syms: &[],
        import_syms: &[],
        import_ordinal: &mini.import_ordinal,
        globals: &mini.globals,
        hidden_weak: &no_hidden,
        dylib: options.dylib,
        base,
        discard_locals: options.discard_locals,
        debug_map: options.debug_map,
        ast_paths: &[],
        exported: options.exported,
        unexported: options.unexported,
        aliases: &[],
        oso_prefix: None,
    };
    let mut appended: Vec<u8> = Vec::new();
    let mut offsets: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
    let mut intern = |name: Vec<u8>| -> u32 {
        if name.is_empty() {
            return 0;
        }
        *offsets.entry(name).or_insert_with_key(|name| {
            let offset = symtab.strsize + appended.len() as u32;
            appended.extend_from_slice(name);
            appended.push(0);
            offset
        })
    };
    let (mut new_maps, mut new_locals) = (Vec::new(), Vec::new());
    for object in 0..mini.objects.len() {
        let built =
            bald_macho_write::object_symbols(&input, ObjectId::from_usize_unchecked(object))
                .map_err(|error| error.to_string())?;
        for (target, entries) in [
            (&mut new_maps, built.debug_map),
            (&mut new_locals, built.locals),
            (&mut defined, built.defined),
        ] {
            for (name, mut symbol) in entries {
                symbol.n_strx = intern(name);
                target.push(symbol);
            }
        }
    }
    // New imports join the undefined symbols, at the end so that the
    // indirect table's entries keep naming theirs.
    let mut undefined_index: FxHashMap<Vec<u8>, u32> = FxHashMap::default();
    if slots.iter().any(|slot| slot.known) {
        for (index, symbol) in undefined.iter().enumerate() {
            let name = string(overlay, symbol.n_strx).ok_or("an import's name cannot be read")?;
            undefined_index.insert(name, index as u32);
        }
    }
    for slot in slots.iter().filter(|slot| !slot.known) {
        let ordinal = u16::try_from(slot.ordinal)
            .ok()
            .filter(|&ordinal| ordinal <= 0xff)
            .ok_or("a new import's dylib ordinal does not fit")?;
        undefined_index.insert(slot.name.clone(), undefined.len() as u32);
        undefined.push(Nlist64 {
            n_strx: intern(slot.name.clone()),
            n_type: bald_macho::N_EXT,
            n_sect: 0,
            n_desc: (ordinal << 8) | if slot.weak { bald_macho::N_WEAK_REF } else { 0 },
            n_value: 0,
        });
    }
    locals.extend(new_maps);
    locals.extend(new_locals);
    let new_nlocal = locals.len() as u32;
    let new_ndef = defined.len() as u32;
    let mut table: Vec<u8> =
        Vec::with_capacity((locals.len() + defined.len() + undefined.len()) * 16);
    for symbol in locals.iter().chain(&defined).chain(&undefined) {
        table.extend_from_slice(&symbol.n_strx.to_le_bytes());
        table.push(symbol.n_type);
        table.push(symbol.n_sect);
        table.extend_from_slice(&symbol.n_desc.to_le_bytes());
        table.extend_from_slice(&symbol.n_value.to_le_bytes());
    }

    // The indirect table names undefined symbols by index, which moved.
    let old_undef = (nlocal + ndef) as u32;
    let new_undef = new_nlocal + new_ndef;
    let indirect = OutputImage::read_at(
        file,
        u64::from(dysymtab.indirect_offset),
        dysymtab.indirect_count as usize * 4,
    )
    .ok_or("the indirect symbol table cannot be read")?;
    let mut indirect: Vec<u32> = (indirect.as_chunks::<4>().0.iter())
        .map(|bytes| {
            let entry = u32::from_le_bytes(*bytes);
            if entry & INDIRECT_FLAGS != 0 {
                entry
            } else {
                entry - old_undef + new_undef
            }
        })
        .collect();
    // The new stub and GOT entries name their imports.
    let table_of = |name: &str| {
        image
            .sections
            .iter()
            .find(|section| section.sectname == name)
    };
    for slot in slots {
        let symbol = undefined_index
            .get(&slot.name)
            .ok_or("a new import's symbol is missing")?
            + new_undef;
        for (address, table, width) in [
            (
                slot.stub,
                "__stubs",
                bald_macho_incr_tables::slots::STUB_SIZE,
            ),
            (slot.new_got.then_some(slot.got), "__got", 8),
        ] {
            let (Some(address), Some(section)) = (address, table_of(table)) else {
                continue;
            };
            let entry = section.reserved1 as usize + ((address - section.addr) / width) as usize;
            *indirect
                .get_mut(entry)
                .ok_or("a new entry lies past the indirect symbol table")? = symbol;
        }
    }
    let indirect: Vec<u8> = indirect
        .iter()
        .flat_map(|entry| entry.to_le_bytes())
        .collect();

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
            if symbol.is_stab()
                || !symbol.is_defined_sect()
                || object.sym_name(symbol).starts_with(b"L")
            {
                continue;
            }
            let atom = object.sym_sect[symbol_index];
            let Some(placement) = mini.placements.get(bald_macho_ids::AtomId::new(
                ObjectId::from_usize_unchecked(object_index),
                atom,
            )) else {
                continue;
            };
            let section = &mini.out_secs[placement.out_sec.index()];
            if section.flags & bald_macho::S_ATTR_PURE_INSTRUCTIONS == 0 {
                continue;
            }
            let input = &object.sections[atom.index()];
            starts.push(section.addr + placement.offset + (symbol.n_value - input.addr) - base);
        }
    }
    let function_starts = if image.function_starts.command == 0 {
        Vec::new()
    } else {
        bald_macho_dyld::encode_function_starts(starts)
    };
    // Data in code: none in a changed object, and the old ones' go.
    if mini
        .objects
        .iter()
        .any(|object| object.data_in_code().next().is_some())
    {
        return Err("a changed object has data in code".into());
    }
    let dic_blob = blob(image.data_in_code);
    let old_files: Vec<(u64, u64)> = (old_ranges.iter())
        .filter_map(|&(from, to)| image.file_offset(from).map(|at| (at, at + (to - from))))
        .collect();
    let data_in_code: Vec<u8> = (dic_blob.as_chunks::<8>().0.iter())
        .filter(|entry| {
            let offset = u64::from(u32::from_le_bytes(
                entry[..4].try_into().unwrap_or_default(),
            ));
            !old_files
                .iter()
                .any(|&(from, to)| offset >= from && offset < to)
        })
        .flatten()
        .copied()
        .collect();
    let exports = match image.dyld_info {
        Some(info) => OutputImage::read_at(file, u64::from(info.export.0), info.export.1 as usize)
            .ok_or("the export trie cannot be read")?,
        None => blob(image.exports),
    };

    // Lay the tail out: the old string table's last page, the new names,
    // then every other table.
    let mut bytes = OutputImage::read_at(file, start, (string_end - start) as usize)
        .ok_or("the string table cannot be read")?;
    bytes.extend_from_slice(&appended);
    let align8 = |bytes: &mut Vec<u8>| bytes.resize(bytes.len().next_multiple_of(8), 0);
    align8(&mut bytes);
    let place = |bytes: &mut Vec<u8>, piece: &[u8]| -> u32 {
        let offset = (start + bytes.len() as u64) as u32;
        bytes.extend_from_slice(piece);
        offset
    };
    let (rebase, bind, chained): (&[u8], &[u8], &[u8]) = match dyld {
        Dyld::Chained(chained) => (&[], &[], chained),
        Dyld::Classic { rebase, bind } => (rebase, bind, &[]),
    };
    let rebase_at = place(&mut bytes, rebase);
    let bind_at = place(&mut bytes, bind);
    let weak_bind = match image.dyld_info {
        Some(info) => {
            OutputImage::read_at(file, u64::from(info.weak_bind.0), info.weak_bind.1 as usize)
                .ok_or("the weak-bind stream cannot be read")?
        }
        None => Vec::new(),
    };
    let weak_bind_at = place(&mut bytes, &weak_bind);
    let chained_at = place(&mut bytes, chained);
    let exports_at = place(&mut bytes, &exports);
    let starts_at = place(&mut bytes, &function_starts);
    let dic_at = place(&mut bytes, &data_in_code);
    let symtab_at = place(&mut bytes, &table);
    let indirect_at = place(&mut bytes, &indirect);
    bytes.resize(bytes.len().next_multiple_of(16), 0);
    let code_limit = start + bytes.len() as u64;

    // The commands that point into it.
    let head = |overlay: &mut Overlay<'_>, at: usize, value: u32| -> Result<(), String> {
        overlay
            .write(at as u64, &value.to_le_bytes())
            .ok_or_else(|| "a load command cannot be written".into())
    };
    if let Some(info) = image.dyld_info {
        for (field, offset, size) in [
            (8, rebase_at, rebase.len()),
            (16, bind_at, bind.len()),
            (24, weak_bind_at, weak_bind.len()),
            (32, 0, 0),
            (40, exports_at, exports.len()),
        ] {
            head(
                overlay,
                info.command + field,
                if size == 0 { 0 } else { offset },
            )?;
            head(overlay, info.command + field + 4, size as u32)?;
        }
    }
    for (data, offset, size) in [
        (image.chained, chained_at, chained.len()),
        (image.exports, exports_at, exports.len()),
        (image.function_starts, starts_at, function_starts.len()),
        (image.data_in_code, dic_at, data_in_code.len()),
    ] {
        if data.command != 0 {
            head(overlay, data.command + 8, offset)?;
            head(overlay, data.command + 12, size as u32)?;
        }
    }
    head(overlay, symtab.command + 8, symtab_at)?;
    head(
        overlay,
        symtab.command + 12,
        (locals.len() + defined.len() + undefined.len()) as u32,
    )?;
    head(
        overlay,
        symtab.command + 20,
        symtab.strsize + appended.len() as u32,
    )?;
    let dysymtab_at = dysymtab.command;
    head(overlay, dysymtab_at + 12, new_nlocal)?;
    head(overlay, dysymtab_at + 16, new_nlocal)?;
    head(overlay, dysymtab_at + 20, new_ndef)?;
    head(overlay, dysymtab_at + 24, new_undef)?;
    head(overlay, dysymtab_at + 28, undefined.len() as u32)?;
    head(overlay, dysymtab_at + 56, indirect_at)?;
    Ok(Tail {
        start,
        bytes,
        code_limit,
    })
}

/// `path` under a renamed object's new path: the whole name, or an archive's
/// path before its member.
fn rename_path(path: &str, renamed: &FxHashMap<String, String>) -> Option<String> {
    if let Some(new) = renamed.get(path) {
        return Some(new.clone());
    }
    let (archive, member) = path.split_at(path.find('(')?);
    renamed.get(archive).map(|new| format!("{new}{member}"))
}

/// An `N_SO` naming an object by its raw name, when its DWARF names no
/// source, follows the object's rename.
#[allow(clippy::too_many_arguments)]
fn rename(
    _file: &File,
    overlay: &mut Overlay<'_>,
    _scratch: &mut Vec<u8>,
    start: u64,
    symbol: &Nlist64,
    name: &[u8],
    raw: &FxHashMap<&str, &str>,
    stroff: u32,
) -> Result<(), String> {
    let text = String::from_utf8_lossy(name);
    let new = raw
        .get(text.as_ref())
        .map(|new| new.to_string())
        .or_else(|| {
            let (archive, member) = text.split_at(text.find('(')?);
            raw.get(archive).map(|new| format!("{new}{member}"))
        });
    match new {
        Some(new) => write_string(
            overlay,
            u64::from(stroff) + u64::from(symbol.n_strx),
            new.as_bytes(),
            start,
        ),
        None => Ok(()),
    }
}

/// Rewrite a string of the old table in place, which must keep its length.
fn write_string(
    overlay: &mut Overlay<'_>,
    at: u64,
    bytes: &[u8],
    start: u64,
) -> Result<(), String> {
    if at + bytes.len() as u64 > start {
        return Err("a renamed debug-map path lies in the string table's last page".into());
    }
    overlay
        .write(at, bytes)
        .ok_or_else(|| "a debug-map path cannot be written".into())
}
