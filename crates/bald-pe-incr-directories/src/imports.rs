//! Bind names the changed objects newly refer to that a full link would
//! import: a new import directory in `.idata`'s reserve, and a jump through
//! the address slot in `.text`'s for each code reference.
use bald_coff::CoffObject;
use bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_tables::headers::Headers;
use bald_pe_incr_tables::imports;

const DIRECTORY_IMPORT: usize = 1;

/// Room at the end of output section `name`'s reserve: (output, offset).
fn take(state: &mut State, name: &[u8], len: u64, align: u64) -> Result<(usize, u64), String> {
    let out = state
        .outputs
        .iter()
        .position(|o| o.name == name && o.reserve.1 != 0)
        .ok_or_else(|| {
            format!(
                "{} has no reserve for new imports",
                String::from_utf8_lossy(name)
            )
        })?;
    let o = &mut state.outputs[out];
    let at = o.cursor.next_multiple_of(align);
    if at + len > o.reserve.1 {
        return Err(format!(
            "the reserve of {} is full",
            String::from_utf8_lossy(name)
        ));
    }
    o.cursor = at + len;
    Ok((out, at))
}

fn insert(state: &mut State, name: &[u8], rva: u64) {
    state.add(name_key(name), Resolved::Address(rva));
}

/// `adrp x16, slot; ldr x16, [x16, :lo12:slot]; br x16`.
fn arm64_thunk(rva: u64, slot: u64) -> Result<Vec<u8>, String> {
    let pages = (slot as i64 >> 12) - (rva as i64 >> 12);
    if !(-(1 << 20)..(1 << 20)).contains(&pages) || !slot.is_multiple_of(8) {
        return Err("an import slot is out of a thunk's range".into());
    }
    let pages = pages as u32;
    let adrp = 0x9000_0010 | (pages & 3) << 29 | ((pages >> 2) & 0x7_ffff) << 5;
    let ldr = 0xf940_0210 | ((slot as u32 & 0xfff) / 8) << 10;
    let br = 0xd61f_0200u32;
    Ok([adrp, ldr, br]
        .iter()
        .flat_map(|w| w.to_le_bytes())
        .collect())
}

/// Returns the names it bound, as a full link names them in the PDB's
/// public symbols: each new address slot (`__imp_X`) and each jump (`X`),
/// with its RVA and output section.
pub fn bind(
    state: &mut State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &mut Image<'_>,
    bases: &mut Vec<(u64, u16)>,
) -> Result<Vec<(Vec<u8>, u64, u32)>, String> {
    // (name, importable entry) for each name nothing resolves yet.
    let mut wanted: Vec<(Vec<u8>, u32)> = Vec::new();
    for ((_, object), layout) in objects.iter().zip(layouts) {
        let sections = layout.placed.iter().map(|p| p.section);
        for si in sections.chain(layout.pdata.iter().copied()) {
            for r in object.relocs(si) {
                let Some(symbol) = object.symbols.get(r.symbol.index()) else {
                    continue;
                };
                if symbol.section_number != 0 || symbol.storage_class != IMAGE_SYM_CLASS_EXTERNAL {
                    continue;
                }
                let name = object.symbol_name(symbol);
                if state.resolve(name).is_some() || wanted.iter().any(|(n, _)| n == name) {
                    continue;
                }
                let names = &state.importable.names;
                if let Ok(at) = names.binary_search_by_key(&name_key(name), |entry| entry.0) {
                    wanted.push((name.to_vec(), names[at].1));
                }
            }
        }
    }
    let mut bound = Vec::new();
    if wanted.is_empty() {
        return Ok(bound);
    }
    // Address slots: the image's own where it has one, else new ones.
    let slot_name = |name: &[u8], entry: u32| {
        if entry & 1 == 0 {
            name.to_vec()
        } else {
            [b"__imp_".as_slice(), name].concat()
        }
    };
    let mut added: Vec<(u32, Vec<u8>)> = Vec::new();
    for (name, entry) in &wanted {
        let slot = slot_name(name, *entry);
        if state.resolve(&slot).is_none() && !added.iter().any(|(spec, _)| *spec == entry >> 1) {
            added.push((entry >> 1, slot));
        }
    }
    if !added.is_empty() {
        let (rva, size) = headers
            .directory(image.base(), DIRECTORY_IMPORT)
            .ok_or("unreadable headers")?;
        let existing = match headers.file_offset(u64::from(rva)) {
            Some(at) if size != 0 => image
                .read(at as usize, size as usize)
                .ok_or("the import directory is outside the image")?
                .to_vec(),
            _ => Vec::new(),
        };
        let owned: Vec<_> = added
            .iter()
            .map(|(spec, _)| state.importable.specs[*spec as usize].clone())
            .collect();
        let specs: Vec<imports::Added<'_>> = owned
            .iter()
            .map(|spec| imports::Added {
                dll: &spec.dll,
                name: spec.name.as_deref(),
                hint: spec.hint,
            })
            .collect();
        // Size the directory first, then lay it out where it lands.
        let existing = imports::descriptors(&existing).to_vec();
        let len = imports::directory(&existing, &specs, 0, headers.pe32)
            .ok_or("cannot lay out the import directory")?
            .bytes
            .len() as u64;
        // Import directories are located by the PE data directory, and IATs
        // also live in .rdata in ordinary Windows images. Borrow an existing
        // section reserve when this image has never needed .idata.
        let storage = [b".idata".as_slice(), b".data", b".rdata", b".text"]
            .into_iter()
            .find(|name| {
                state.outputs.iter().any(|o| {
                    o.name == *name
                        && o.reserve.1 != 0
                        && o.cursor
                            .next_multiple_of(8)
                            .checked_add(len)
                            .is_some_and(|end| end <= o.reserve.1)
                })
            })
            .ok_or("the image has no reserve for new imports")?;
        let (out, at) = take(state, storage, len, 8)?;
        let o = &state.outputs[out];
        let (base, file) = (o.rva + at, o.file_off + at);
        let directory = imports::directory(&existing, &specs, base, headers.pe32)
            .ok_or("cannot lay out the import directory")?;
        image.write(file as usize, &directory.bytes)?;
        let at = headers.directory_at(DIRECTORY_IMPORT);
        let rva = u32::try_from(base).map_err(|_| "the import directory is past 4 GiB")?;
        image.write(at, &rva.to_le_bytes())?;
        image.write(at + 4, &directory.size.to_le_bytes())?;
        for ((_, slot), rva) in added.iter().zip(directory.slots) {
            insert(state, slot, rva);
            bound.push((slot.clone(), rva, out as u32));
        }
    }
    // A jump through the slot for each code reference.
    for (name, entry) in wanted.iter().filter(|(_, entry)| entry & 1 == 1) {
        let Some(Resolved::Address(slot)) = state.resolve(&slot_name(name, *entry)) else {
            return Err("an import has no address slot".into());
        };
        let len = if state.arm64() { 12 } else { 8 };
        let (out, at) = take(state, b".text", len, 8)?;
        let o = &state.outputs[out];
        let rva = o.rva + at;
        let jump = if state.arm64() {
            arm64_thunk(rva, slot)?
        } else if headers.pe32 {
            let address = u32::try_from(state.image_base + slot)
                .map_err(|_| "an import address exceeds PE32")?;
            let mut jump = vec![0xff, 0x25];
            jump.extend_from_slice(&address.to_le_bytes());
            jump.extend_from_slice(&[0xcc, 0xcc]);
            bases.push((rva + 2, 3));
            jump
        } else {
            let rel = i32::try_from(slot as i64 - (rva as i64 + 6))
                .map_err(|_| "an import slot is out of a jump's range")?;
            let mut jump = vec![0xff, 0x25];
            jump.extend_from_slice(&rel.to_le_bytes());
            jump.extend_from_slice(&[0xcc, 0xcc]);
            jump
        };
        image.write((o.file_off + at) as usize, &jump)?;
        insert(state, name, rva);
        bound.push((name.clone(), rva, out as u32));
    }
    Ok(bound)
}

#[cfg(test)]
mod tests {
    #[test]
    fn arm64_thunks_load_their_slot_page_relative() {
        let words: Vec<u32> = super::arm64_thunk(0x1000, 0x3008)
            .unwrap()
            .as_chunks::<4>()
            .0
            .iter()
            .map(|w| u32::from_le_bytes(*w))
            .collect();
        // adrp x16, #+2 pages; ldr x16, [x16, #8]; br x16
        assert_eq!(words, [0xd000_0010, 0xf940_0610, 0xd61f_0200]);
        assert!(super::arm64_thunk(0x1000, 0x3004).is_err());
    }
}
