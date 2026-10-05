//! The re-placing PE incremental patch: changed objects are laid out again
//! within the image, in their old slots or its reserves, and the image's
//! base relocations and exception table are rebuilt around them. See
//! docs/pe-incremental.md.
pub mod emit;
pub mod expand;
pub mod place;

use bald_pe_incr_state::state::{Resolved, State, name_key};
use bald_pe_incr_tables::headers::{DIRECTORY_BASERELOC, DIRECTORY_EXCEPTION, Headers};
use bald_pe_incr_tables::tables;
use std::collections::BTreeMap;

/// Why a patch cannot apply, and the changed objects the next full link
/// should record in detail.
pub struct Miss {
    pub reason: String,
    pub cold: Vec<String>,
}

impl From<String> for Miss {
    fn from(reason: String) -> Self {
        Miss {
            reason,
            cold: Vec::new(),
        }
    }
}

impl From<&str> for Miss {
    fn from(reason: &str) -> Self {
        reason.to_owned().into()
    }
}

pub struct Patched {
    pub image: Vec<u8>,
    /// File ranges of `image` that differ from the old output.
    pub dirty: Vec<(usize, usize)>,
    pub state: Vec<u8>,
}

fn hash(bytes: &[u8]) -> [u8; 16] {
    twox_hash::XxHash3_128::oneshot(bytes).to_le_bytes()
}

fn put32(image: &mut [u8], at: usize, value: u32, dirty: &mut Vec<(usize, usize)>) {
    image[at..at + 4].copy_from_slice(&value.to_le_bytes());
    dirty.push((at, at + 4));
}

/// Merge overlapping or touching sorted ranges.
fn merged(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out: Vec<(u64, u64)> = Vec::with_capacity(ranges.len());
    for (start, end) in ranges {
        match out.last_mut() {
            Some(last) if start <= last.1 => last.1 = last.1.max(end),
            _ => out.push((start, end)),
        }
    }
    out
}

pub fn patch(
    encoded: &[u8],
    changed: &BTreeMap<String, Vec<u8>>,
    mut image: Vec<u8>,
    has_pdb: bool,
) -> Result<Patched, Miss> {
    let mut state = State::decode(encoded).ok_or("the re-placing state is unreadable")?;
    if hash(&image) != state.image_hash {
        return Err("the output changed since the last link".into());
    }
    let headers = Headers::parse(&image).ok_or("the output's headers are unreadable")?;
    if state.machine != bald_coff_types::IMAGE_FILE_MACHINE_AMD64 {
        return Err("re-placing patches support x64 images only".into());
    }
    if headers.dll_characteristics & 0x4000 != 0 {
        return Err("/GUARD:CF images do not re-place objects".into());
    }
    if has_pdb {
        return Err("re-placing patches do not update PDBs yet".into());
    }
    let found = expand::changed_objects(&state, changed)?;
    let cold: Vec<String> = found
        .iter()
        .filter(|(index, _)| state.objects[*index].detail.is_none())
        .map(|(index, _)| state.objects[*index].name.clone())
        .collect();
    if let Some(first) = cold.first() {
        return Err(Miss {
            reason: format!("{first} has no patch record yet; this link records it"),
            cold,
        });
    }
    let objects: Vec<_> = found
        .iter()
        .map(|&(index, data)| {
            bald_coff::CoffObject::parse(state.objects[index].name.clone(), data)
                .map(|object| (index, object))
                .map_err(|_| Miss::from("a changed object no longer parses"))
        })
        .collect::<Result<_, _>>()?;
    // Lay every changed object out first, so each may refer to the others'
    // new definitions.
    let mut layouts = Vec::with_capacity(objects.len());
    for (index, object) in &objects {
        let layout = place::place(&mut state, *index, object)?;
        for (name, rva, out) in &layout.new_names {
            let key = name_key(name);
            let at = state.names.partition_point(|entry| entry.0 < key);
            state.names.insert(
                at,
                (
                    key,
                    Resolved::Defined {
                        rva: *rva,
                        out: *out,
                    },
                ),
            );
        }
        layouts.push(layout);
    }
    let mut dirty = Vec::new();
    let mut bases = Vec::new();
    let mut pdata = Vec::new();
    let mut removed = Vec::new();
    for ((_, object), layout) in objects.iter().zip(&layouts) {
        let emitted = emit::emit(&state, object, layout, &mut image, &mut dirty)?;
        bases.extend(emitted.bases);
        pdata.extend(emitted.pdata);
        removed.extend(layout.old_ranges.iter().copied());
        for p in &layout.placed {
            let o = &state.outputs[p.out as usize];
            removed.push((o.rva + p.off, o.rva + p.off + p.capacity));
        }
    }
    let removed = merged(removed);
    rewrite_pdata(
        &mut state, &headers, &mut image, &removed, &pdata, &mut dirty,
    )?;
    image = rewrite_relocs(&headers, image, &removed, &bases, &mut dirty)?;
    for ((index, object), layout) in objects.into_iter().zip(layouts) {
        let entry = &mut state.objects[index];
        entry.digest = bald_pe_write_plan::coff_content_digest(&object);
        entry.detail = Some(layout.detail);
    }
    state.image_hash = hash(&image);
    Ok(Patched {
        image,
        dirty,
        state: state.encode(),
    })
}

/// Replace the changed objects' records in the sorted exception table.
fn rewrite_pdata(
    state: &mut State,
    headers: &Headers,
    image: &mut [u8],
    removed: &[(u64, u64)],
    added: &[u8],
    dirty: &mut Vec<(usize, usize)>,
) -> Result<(), Miss> {
    let Some((out, used)) = state.pdata else {
        return if added.is_empty() {
            Ok(())
        } else {
            Err("the image has no exception table".into())
        };
    };
    let o = &state.outputs[out as usize];
    let start = o.file_off as usize;
    let old = image
        .get(start..start + used as usize)
        .ok_or("the exception table is outside the image")?;
    let table =
        tables::rebuild_pdata(old, 12, removed, added).ok_or("the exception table is malformed")?;
    let capacity = if o.reserve.1 == 0 {
        o.size
    } else {
        o.reserve.1
    };
    if table.len() as u64 > capacity {
        return Err("the exception table's reserve is full".into());
    }
    let end = start + table.len().max(used as usize);
    image[start..start + table.len()].copy_from_slice(&table);
    image[start + table.len()..end].fill(0);
    dirty.push((start, end));
    let at = headers.directory_at(DIRECTORY_EXCEPTION);
    put32(image, at + 4, table.len() as u32, dirty);
    state.pdata = Some((out, table.len() as u64));
    Ok(())
}

/// Rebuild `.reloc`, the image's last section, which may grow or shrink.
fn rewrite_relocs(
    headers: &Headers,
    mut image: Vec<u8>,
    removed: &[(u64, u64)],
    added: &[(u64, u16)],
    dirty: &mut Vec<(usize, usize)>,
) -> Result<Vec<u8>, Miss> {
    let (rva, size) = headers
        .directory(&image, DIRECTORY_BASERELOC)
        .ok_or("unreadable headers")?;
    if size == 0 {
        return if added.is_empty() {
            Ok(image)
        } else {
            Err("the image has no base relocations".into())
        };
    }
    let section = headers
        .sections
        .iter()
        .find(|s| s.rva == rva)
        .ok_or("the base relocations are not a section of their own")?;
    let last = headers
        .sections
        .iter()
        .all(|s| s.rva <= section.rva && s.raw_offset <= section.raw_offset);
    if !last {
        return Err("the base relocations are not the image's last section".into());
    }
    let start = section.raw_offset as usize;
    let old = image
        .get(start..start + size as usize)
        .ok_or("the base relocations are outside the image")?;
    let sites = tables::parse_relocs(old).ok_or("the base relocations are malformed")?;
    let table =
        tables::rebuild_relocs(&sites, removed, added).ok_or("cannot encode base relocations")?;
    let raw = (table.len() as u32).next_multiple_of(headers.file_alignment.max(1));
    image.resize(start + raw as usize, 0);
    image[start..start + table.len()].copy_from_slice(&table);
    image[start + table.len()..].fill(0);
    dirty.push((start, image.len()));
    put32(&mut image, section.at + 8, table.len() as u32, dirty);
    put32(&mut image, section.at + 16, raw, dirty);
    put32(
        &mut image,
        headers.directory_at(DIRECTORY_BASERELOC) + 4,
        table.len() as u32,
        dirty,
    );
    let end = (rva + table.len() as u32).next_multiple_of(headers.section_alignment.max(1));
    put32(&mut image, headers.size_of_image_at(), end, dirty);
    Ok(image)
}
