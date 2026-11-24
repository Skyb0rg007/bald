//! Debug information for a re-placing patch: the replaced inputs' compile
//! units give way to the placed inputs', appended in each debug section's
//! room and relocated against where their functions and data now are.
use crate::{Placing, Resolver};
use bald_wasm_replace_image::Image;
use bald_wasm_replace_state::{Custom, State};
use hashbrown::{HashMap, HashSet};

/// Each placed input's debug contributions, and the debug sections the
/// image lacked, made: (name, contents).
pub(crate) type Debugged = (Vec<Vec<Custom>>, Vec<(String, Vec<u8>)>);

/// A debug section: where its contents start and end, and the room after it.
struct Debug {
    start: usize,
    contents: usize,
    end: usize,
    room: (usize, usize),
    tail: Vec<u8>,
}

/// An abbreviation for a compile unit with no children and one attribute,
/// DW_AT_lo_user as a DW_FORM_block4: a unit that holds nothing a debugger
/// reads, as long as its block makes it.
const FILLER_ABBREV: [u8; 9] = [1, 0x11, 0, 0x80, 0x40, 0x04, 0, 0, 0];

/// A compile unit `len` bytes long, of DWARF `version`, holding nothing.
fn filler(version: u16, address_size: u8, abbrev: u32, len: usize) -> Option<Vec<u8>> {
    let header = if version >= 5 { 12 } else { 11 };
    let block = len.checked_sub(header + 1 + 4)?;
    let mut unit = Vec::with_capacity(len);
    unit.extend(u32::try_from(len - 4).ok()?.to_le_bytes());
    unit.extend(version.to_le_bytes());
    if version >= 5 {
        unit.extend([1, address_size]);
        unit.extend(abbrev.to_le_bytes());
    } else {
        unit.extend(abbrev.to_le_bytes());
        unit.push(address_size);
    }
    unit.push(1);
    unit.extend(u32::try_from(block).ok()?.to_le_bytes());
    unit.resize(len, 0);
    Some(unit)
}

/// Blank the replaced inputs' `.debug_info` units and append the placed
/// inputs' debug contributions. Returns each placed input's contributions.
#[expect(clippy::too_many_arguments, reason = "the patch's parts, each its own")]
pub(crate) fn plan(
    image: &Image<'_>,
    bytes: &[u8],
    state: &State,
    replaced: &HashSet<&str>,
    placings: &[Placing<'_>],
    resolver: &mut Resolver<'_, '_>,
    offset: &dyn Fn(u32) -> Option<u64>,
    writes: &mut Vec<(u64, Vec<u8>)>,
) -> Result<Debugged, String> {
    let mut sections: HashMap<String, Debug> = HashMap::new();
    for (i, &s) in image.sections.iter().enumerate() {
        let Some((name, contents)) = bald_wasm_room::custom_name(bytes, s).filter(|_| s.id == 0) else { continue };
        let Some(name) = std::str::from_utf8(name).ok().filter(|n| n.starts_with(".debug_")) else { continue };
        let room = image.is_room(i + 1).then(|| image.sections[i + 1]).map(|r| (r.start, r.end));
        let room = room.filter(|_| s.payload - s.start == 6).ok_or_else(|| format!("{name} has no room after it"))?;
        sections.insert(name.to_owned(), Debug { start: s.start, contents, end: s.end, room, tail: Vec::new() });
    }
    let wants_debug = placings.iter().any(|p| p.object.custom.iter().any(|c| c.name.starts_with(".debug_")));
    if sections.is_empty() && !wants_debug {
        return Ok((vec![Vec::new(); placings.len()], Vec::new()));
    }
    // Debug sections the image lacks are made at its end.
    let mut fresh: Vec<String> = Vec::new();
    for placing in placings {
        for custom in placing.object.custom.iter().filter(|c| c.name.starts_with(".debug_")) {
            if !sections.contains_key(custom.name.as_str()) && !fresh.contains(&custom.name) {
                fresh.push(custom.name.clone());
            }
        }
    }
    for name in &fresh {
        sections.insert(name.clone(), Debug { start: 0, contents: 0, end: 0, room: (0, 0), tail: Vec::new() });
    }
    // The filler units' abbreviation, once per patch.
    let abbrev = sections.get_mut(".debug_abbrev").ok_or("no .debug_abbrev")?;
    let filler_abbrev = u32::try_from(abbrev.end - abbrev.contents).map_err(|_| "a debug section is too large")?;
    abbrev.tail.extend(FILLER_ABBREV);
    if let Some(info) = sections.get(".debug_info") {
        for object in state.objects.iter().filter(|o| replaced.contains(o.name.as_str())) {
            for c in object.customs.iter().filter(|c| c.section == ".debug_info") {
                let at = info.contents + usize::try_from(c.offset).map_err(|_| "a unit is out of range")?;
                let len = usize::try_from(c.len).map_err(|_| "a unit is out of range")?;
                let unit = bytes.get(at..at + len).filter(|_| at + len <= info.end).ok_or("a unit is out of range")?;
                let version = u16::from_le_bytes([*unit.get(4).ok_or("a unit is cut short")?, unit[5]]);
                let address_size = *unit.get(if version >= 5 { 7 } else { 10 }).ok_or("a unit is cut short")?;
                let blank = filler(version, address_size, filler_abbrev, len).ok_or("a unit is too short to blank")?;
                writes.push((at as u64, blank));
            }
        }
    }
    let mut out = Vec::with_capacity(placings.len());
    for (oi, placing) in placings.iter().enumerate() {
        let object = &placing.object;
        // Where each contribution goes: after what the section holds and
        // what this patch appended before it.
        let mut bases: HashMap<usize, u64> = HashMap::new();
        let mut records = Vec::new();
        for custom in object.custom.iter().filter(|c| c.name.starts_with(".debug_")) {
            let section = sections.get_mut(custom.name.as_str()).ok_or("a debug section went")?;
            let base = (section.end - section.contents + section.tail.len()) as u64;
            bases.insert(custom.section, base);
            section.tail.resize(section.tail.len() + custom.chunk.bytes.len(), 0);
            records.push(Custom { section: custom.name.clone(), offset: base, len: custom.chunk.bytes.len() as u64 });
        }
        for custom in object.custom.iter().filter(|c| c.name.starts_with(".debug_")) {
            let mut contents = custom.chunk.bytes.to_vec();
            let tombstone = bald_wasm_patch::tombstone(&custom.name);
            for r in object.relocs(&custom.chunk).iter() {
                let symbol = object.symbols.get(r.index()).ok_or("a debug relocation names no symbol")?;
                let value = match r.kind {
                    8 => {
                        let ci = (symbol.index as usize).checked_sub(object.imports.len());
                        let body =
                            ci.and_then(|ci| placing.bodies.get(ci).copied().flatten()).filter(|_| !symbol.undefined());
                        body.and_then(offset).map_or(tombstone, |at| at.wrapping_add_signed(r.addend))
                    }
                    9 => {
                        let base = bases.get(&(symbol.index as usize)).copied();
                        base.map_or(tombstone, |b| b.wrapping_add_signed(r.addend))
                    }
                    _ => resolver.value(oi, placing, &r).unwrap_or(tombstone),
                };
                let field =
                    contents.get_mut(r.offset..r.offset + r.width()).ok_or("a debug relocation lies outside")?;
                r.write_value(field, value & 0xffff_ffff).map_err(|e| e.to_string())?;
            }
            let section = sections.get_mut(custom.name.as_str()).ok_or("a debug section went")?;
            let base = usize::try_from(bases[&custom.section]).map_err(|_| "a debug section is too large")?;
            let at = base - (section.end - section.contents);
            section.tail[at..at + contents.len()].copy_from_slice(&contents);
        }
        out.push(records);
    }
    let made: Vec<(String, Vec<u8>)> =
        fresh.into_iter().filter_map(|name| Some((name.clone(), sections.remove(&name)?.tail))).collect();
    for section in sections.values_mut().filter(|s| !s.tail.is_empty()) {
        let left = (section.room.1 - section.room.0)
            .checked_sub(section.tail.len() + bald_wasm_room::FRAMING)
            .ok_or("a debug section's room is used up")?;
        let size = u32::try_from(section.end - section.start - 6 + section.tail.len()).map_err(|_| "too large")?;
        writes.push((section.start as u64 + 1, bald_wasm_room::padded(size).to_vec()));
        let mut tail = std::mem::take(&mut section.tail);
        tail.push(0);
        tail.extend(bald_wasm_room::padded((1 + bald_wasm_room::NAME.len() + left) as u32));
        tail.push(bald_wasm_room::NAME.len() as u8);
        tail.extend(bald_wasm_room::NAME.as_bytes());
        writes.push((section.end as u64, tail));
    }
    Ok((out, made))
}
