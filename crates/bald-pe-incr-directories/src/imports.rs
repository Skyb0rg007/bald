//! Bind names the changed objects newly refer to that a full link would
//! import: a new import directory in `.idata`'s reserve, and a jump through
//! the address slot in `.text`'s for each code reference.

use bald_binary_read::endian::{ByteOrder, Le};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_MEM_WRITE, IMAGE_SYM_CLASS_EXTERNAL};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_tables::headers::Headers;
use bald_pe_incr_tables::imports;
use bald_pe_write_reloc::imports::write_import_thunk;
use bald_relink_reason::{Cause, Decline};

const DIRECTORY_IMPORT: usize = 1;
const DIRECTORY_IAT: usize = 12;

/// Room at the end of output section `name`'s reserve: (output, offset).
fn take(state: &mut State, name: &[u8], len: u64, align: u64) -> Result<(usize, u64), Decline> {
    let out = state
        .outputs
        .iter()
        .position(|o| o.name == name && o.reserve.1 != 0)
        .ok_or_else(|| format!("{} has no reserve for new imports", String::from_utf8_lossy(name)))?;
    let o = &mut state.outputs[out];
    let at = o.cursor.next_multiple_of(align);
    if at + len > o.reserve.1 {
        let detail = format!("the reserve of {} is full", String::from_utf8_lossy(name));
        return Err(Decline { cause: Cause::ReserveFull(name.to_vec()), ..Decline::proof(detail) });
    }
    o.cursor = at + len;
    Ok((out, at))
}

fn insert(state: &mut State, name: &[u8], rva: u64) {
    state.add(name_key(name), Resolved::Address(rva));
}

pub struct Bound {
    pub imports: Vec<(Vec<u8>, u64, u32)>,
    pub headers: Option<Headers>,
}
/// Returns the names it bound, as a full link names them in the PDB's
/// public symbols: each new address slot (`__imp_X`) and each jump (`X`),
/// with its RVA and output section.
#[expect(clippy::too_many_arguments)]
pub fn bind(
    state: &mut State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &mut Image<'_>,
    bases: &mut Vec<(u64, u16)>,
    auto_requests: &mut Vec<u128>,
    append_dlls: bool,
) -> Result<Bound, Decline> {
    // (name, importable entry) for each name nothing resolves yet.
    let mut wanted: Vec<(Vec<u8>, u32)> = Vec::new();
    let pseudo = std::cell::OnceCell::new();
    for &key in auto_requests.iter() {
        let view = pseudo
            .get_or_init(|| state.pseudo.as_deref().and_then(bald_pe_incr_pseudo_state::View::parse))
            .as_ref()
            .ok_or("an auto-import request has no provenance")?;
        let alias = view.aliases().get(key).ok_or("an auto-import request has no declaration")?;
        let name = view.provider_name(alias.import).ok_or("an auto-import request has no canonical IAT spelling")?;
        if state.resolve_key(alias.import).is_none() {
            let names = &state.importable.names;
            let at = names
                .binary_search_by_key(&alias.import, |entry| entry.0)
                .map_err(|_| "an auto-import request has no first-provider archive proof")?;
            if names[at].1 & 1 != 0 {
                return Err("an auto-import provider is not an IAT cell".into());
            }
            if !wanted.iter().any(|(n, _)| n == name) {
                wanted.push((name.to_vec(), names[at].1));
            }
        }
    }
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
                } else if let Some(view) =
                    pseudo.get_or_init(|| state.pseudo.as_deref().and_then(bald_pe_incr_pseudo_state::View::parse))
                    && view.aliases().get(name_key(name)).is_some_and(|alias| {
                        view.aliases()
                            .get(alias.base)
                            .is_some_and(|base| base.owned || state.resolve_key(base.source).is_none())
                    })
                {
                    let key = name_key(name);
                    if !auto_requests.contains(&key) {
                        auto_requests.push(key);
                    }
                    let alias = view.aliases().get(key).ok_or("missing auto-import declaration")?;
                    let slot =
                        view.provider_name(alias.import).ok_or("missing canonical auto-import spelling")?.to_vec();
                    if state.resolve(&slot).is_some() || wanted.iter().any(|(name, _)| *name == slot) {
                        continue;
                    }
                    if let Ok(at) = names.binary_search_by_key(&name_key(&slot), |entry| entry.0) {
                        if names[at].1 & 1 != 0 {
                            return Err("an auto-import provider is not an IAT slot".into());
                        }
                        wanted.push((slot, names[at].1));
                    }
                }
            }
        }
    }
    let mut bound = Vec::new();
    let mut updated = None;
    if wanted.is_empty() {
        return Ok(Bound { imports: bound, headers: updated });
    }
    // Address slots: the image's own where it has one, else new ones.
    let slot_name = |name: &[u8], entry: u32| {
        if entry & 1 == 0 { name.to_vec() } else { [b"__imp_".as_slice(), name].concat() }
    };
    let mut added: Vec<(u32, Vec<u8>)> = Vec::new();
    for (name, entry) in &wanted {
        let slot = slot_name(name, *entry);
        if state.resolve(&slot).is_none() && !added.iter().any(|(spec, _)| *spec == entry >> 1) {
            added.push((entry >> 1, slot));
        }
    }
    if !added.is_empty() {
        let (rva, size) = crate::retire::directory(image, headers)?;
        let existing = match headers.file_offset(u64::from(rva)) {
            Some(at) if size != 0 => {
                image.read(at as usize, size as usize).ok_or("the import directory is outside the image")?.to_vec()
            }
            _ => Vec::new(),
        };
        let owned: Vec<_> = added.iter().map(|(spec, _)| state.importable.specs[*spec as usize].clone()).collect();
        let specs: Vec<imports::Added<'_>> = owned
            .iter()
            .map(|spec| imports::Added {
                dll: &spec.dll,
                name: spec.name.as_ref().map(|n| n.as_slice()),
                hint: spec.hint,
            })
            .collect();
        if !append_dlls {
            prove_dll_groups(image, headers, imports::descriptors(&existing), &specs)?;
        }
        // Size the directory first, then lay it out where it lands.
        let existing = imports::descriptors(&existing).to_vec();
        let len = imports::directory(&existing, &specs, 0, headers.pe32)
            .ok_or("cannot lay out the import directory")?
            .bytes
            .len() as u64;
        // Import directories are located by the PE data directory, and IATs
        // also live in .rdata in ordinary Windows images. Borrow an existing
        // section reserve when this image has never needed .idata. Once the
        // image has an IAT directory, the loader makes only that range
        // writable while it binds: new address tables outside it must lie
        // in writable storage.
        let iat_directory =
            headers.directory(image.base(), DIRECTORY_IAT).is_some_and(|(rva, size)| rva != 0 && size != 0);
        let storage = [b".idata".as_slice(), b".data", b".rdata", b".text"]
            .into_iter()
            .find(|name| {
                state.outputs.iter().any(|o| {
                    o.name == *name
                        && o.reserve.1 != 0
                        && (!iat_directory || o.chars & IMAGE_SCN_MEM_WRITE != 0)
                        && o.cursor.next_multiple_of(8).checked_add(len).is_some_and(|end| end <= o.reserve.1)
                })
            })
            .ok_or("the image has no reserve for new imports")?;
        let output = state
            .outputs
            .iter()
            .position(|out| out.name == storage && out.reserve.1 != 0)
            .ok_or("import output has no reserve")?;
        let number = headers
            .sections
            .iter()
            .position(|h| u64::from(h.rva) == state.outputs[output].rva)
            .ok_or("import output has no section header")?;
        let output = &mut state.outputs[output];
        updated = bald_pe_incr_sections::backing::ensure(output, headers, number, output.reserve.1, true, image)
            .map_err(|error| error.to_string())?;
        let (out, at) = take(state, storage, len, 8)?;
        let o = &state.outputs[out];
        let (base, file) = (o.rva + at, o.file_off + at);
        let mut directory =
            imports::directory(&existing, &specs, base, headers.pe32).ok_or("cannot lay out the import directory")?;
        if append_dlls {
            crate::import_order::reorder(state, image, headers, &mut directory, base, existing.len() / 20)?;
        }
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
        let mut jump = vec![0xcc; len as usize];
        if !state.arm64() && headers.pe32 {
            let address = u32::try_from(state.image_base + slot).map_err(|_| "an import address exceeds PE32")?;
            jump[..2].copy_from_slice(&[0xff, 0x25]);
            Le::put_at::<u32>(&mut jump, 2, address);
            bases.push((rva + 2, 3));
        } else {
            write_import_thunk(&mut jump, state.arm64(), rva, slot).map_err(|_| {
                if state.arm64() {
                    "an import slot is out of a thunk's range"
                } else {
                    "an import slot is out of a jump's range"
                }
            })?;
        }
        image.write((o.file_off + at) as usize, &jump)?;
        insert(state, name, rva);
        bound.push((name.clone(), rva, out as u32));
    }
    Ok(Bound { imports: bound, headers: updated })
}

/// Existing IAT addresses can stay fixed while adding names in their DLLs.
/// A distinct DLL's position instead depends on the current command line's
/// discovery queue, which the placement state does not authenticate.
fn prove_dll_groups(
    image: &Image<'_>,
    headers: &Headers,
    existing: &[u8],
    added: &[imports::Added<'_>],
) -> Result<(), String> {
    let mut dlls = Vec::new();
    for row in existing.as_chunks::<20>().0 {
        let rva = Le::get_at::<u32>(row, 12);
        dlls.push(crate::retire::string(image, headers, u64::from(rva))?);
    }
    if dlls.is_empty() {
        // With no prior DLL, one new group has a uniquely determined order.
        if added.first().is_none_or(|first| added.iter().all(|import| import.dll.eq_ignore_ascii_case(first.dll))) {
            return Ok(());
        }
    } else if added.iter().all(|import| dlls.iter().any(|dll| dll.eq_ignore_ascii_case(import.dll))) {
        return Ok(());
    }
    Err("a new LLD DLL group has no authenticated discovery order; a fresh link is required".into())
}

#[cfg(test)]
mod tests {
    use super::prove_dll_groups;
    use bald_binary_read::endian::{ByteOrder, Le};
    use bald_pe_incr_image::image::Image;
    use bald_pe_incr_tables::headers::{Headers, SectionHeader};
    use bald_pe_incr_tables::imports::Added;

    fn proved(existing: &[&[u8]], added: &[&[u8]]) -> bool {
        let mut bytes = vec![0];
        let mut descriptors = vec![0; existing.len() * 20];
        for (index, dll) in existing.iter().enumerate() {
            Le::put_at(&mut descriptors, index * 20 + 12, bytes.len() as u32);
            bytes.extend_from_slice(dll);
            bytes.push(0);
        }
        let headers = Headers {
            machine: 0x8664,
            pe32: false,
            optional: 0,
            section_alignment: 4096,
            file_alignment: 512,
            dll_characteristics: 0,
            sections: vec![SectionHeader {
                at: 0,
                name: [0; 8],
                virtual_size: bytes.len() as u32,
                rva: 0,
                raw_size: bytes.len() as u32,
                raw_offset: 0,
            }],
        };
        let added: Vec<_> = added.iter().map(|dll| Added { dll, name: None, hint: 1 }).collect();
        prove_dll_groups(&Image::new(&bytes), &headers, &descriptors, &added).is_ok()
    }

    #[test]
    fn existing_dlls_and_the_first_single_dll_keep_the_patch_path() {
        assert!(proved(&[], &[b"first.dll"]));
        assert!(proved(&[b"zeta.dll"], &[b"ZETA.DLL", b"zeta.dll"]));
        assert!(proved(&[b"alpha.dll", b"zeta.dll"], &[b"zeta.dll", b"ALPHA.DLL"]));
    }

    #[test]
    fn distinct_new_dlls_require_a_fresh_discovery_order() {
        assert!(!proved(&[b"zeta.dll"], &[b"alpha.dll"]));
        assert!(!proved(&[], &[b"alpha.dll", b"zeta.dll"]));
    }
}
