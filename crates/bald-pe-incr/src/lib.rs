//! The re-placing PE incremental patch: changed objects are laid out again
//! within the image, in their old slots or its reserves, and the image's
//! base relocations and exception table are rebuilt around them. See
//! docs/pe-incremental.md.
pub mod emit;
pub mod pdb;

use bald_pe_incr_directories::{guard, imports};
use bald_pe_incr_expand as expand;
use bald_pe_incr_image::image;
use bald_pe_incr_place::{cold, place};
use bald_pe_incr_pull as pull;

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

impl From<expand::Refusal> for Miss {
    fn from(refusal: expand::Refusal) -> Self {
        Miss {
            reason: refusal.reason,
            cold: refusal.cold,
        }
    }
}

impl From<&str> for Miss {
    fn from(reason: &str) -> Self {
        reason.to_owned().into()
    }
}

pub struct Patched {
    /// The image's changed ranges, and its new length.
    pub writes: Vec<(usize, Vec<u8>)>,
    pub len: usize,
    /// The PDB's writes and new length, when the link has one.
    pub pdb: Option<pdb::PdbWrites>,
    /// The state's new tail and where it starts (`State::tail`).
    pub state: (usize, Vec<u8>),
}

fn put32(image: &mut image::Image<'_>, at: usize, value: u32) -> Result<(), String> {
    image.write(at, &value.to_le_bytes())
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

/// The PDB a patch updates with the image: its bytes and page size.
pub struct PdbInput<'p> {
    pub bytes: &'p [u8],
    pub page_size: Option<u32>,
}

/// A COFF object with nothing in it: what a removed input becomes.
fn empty_object(machine: u16) -> Vec<u8> {
    let mut out = machine.to_le_bytes().to_vec();
    out.extend_from_slice(&[0; 6]);
    out.extend_from_slice(&20u32.to_le_bytes());
    out.extend_from_slice(&[0; 8]);
    out.extend_from_slice(&4u32.to_le_bytes());
    out
}

pub fn patch<D: AsRef<[u8]>>(
    encoded: &[u8],
    changed: &BTreeMap<String, D>,
    removed: &[String],
    output: &[u8],
    pdb: Option<PdbInput<'_>>,
    phase: &mut dyn FnMut(&str),
) -> Result<Patched, Miss> {
    // Archives a patch reads to pull in new members, mapped once when it
    // needs them; they outlive the objects that borrow them.
    let mut maps: Vec<Option<memmap2::Mmap>> = Vec::new();
    // The relink cache has proven the output is the one this state describes.
    let mut state = State::decode(encoded).ok_or("the re-placing state is unreadable")?;
    let image = image::Image::new(output);
    let headers = Headers::parse(output).ok_or("the output's headers are unreadable")?;
    if !matches!(
        state.machine,
        bald_coff_types::IMAGE_FILE_MACHINE_AMD64 | bald_coff_types::IMAGE_FILE_MACHINE_ARM64
    ) {
        return Err("re-placing patches support x64 images only".into());
    }
    phase("pe-replace-state");
    let empty = empty_object(state.machine);
    // rustc's new codegen-unit objects: objects the patch adds.
    for name in changed.keys() {
        if name.ends_with(".rcgu.o")
            && !state.objects.iter().any(|o| &o.name == name)
            && !state.archives.iter().any(|(path, _)| path == name)
        {
            state.objects.push(bald_pe_incr_state::state::ObjectState {
                name: name.clone(),
                digest: [0; 16],
                raw: 0,
                detail: Some(bald_pe_incr_state::state::ObjectDetail {
                    sections: Vec::new(),
                    pinned: Vec::new(),
                    pdb_state: Vec::new(),
                }),
                ranges: Vec::new(),
            });
        }
    }
    let (found, archives, gone) = expand::changed_objects(&state, changed)?;
    phase("pe-replace-expand");
    for (at, digest, selection) in archives {
        state.archives[at].1 = digest;
        if let Some((rest, index)) = selection {
            let path = &state.archives[at].0;
            if let Some(at) = state.indexes.iter().position(|entry| &entry.0 == path) {
                state.update_index(at, rest, index);
            }
        }
    }
    if found.is_empty() && removed.is_empty() && gone.is_empty() {
        // Rebuilt inputs whose objects are all unchanged: nothing to write.
        return Ok(Patched {
            writes: Vec::new(),
            len: output.len(),
            pdb: None,
            state: state.tail(),
        });
    }
    let mut objects: Vec<_> = found
        .iter()
        .map(|&(index, data)| {
            bald_coff::CoffObject::parse(state.objects[index].name.clone(), data)
                .map(|object| (index, object))
                .map_err(|_| Miss::from("a changed object no longer parses"))
        })
        .collect::<Result<_, _>>()?;
    // Removed codegen units and archive members: objects that now define
    // nothing.
    let removed: Vec<usize> = removed
        .iter()
        .filter_map(|name| state.objects.iter().position(|o| &o.name == name))
        .chain(gone)
        .collect();
    for index in removed {
        let object = bald_coff::CoffObject::parse(state.objects[index].name.clone(), &empty)
            .map_err(|_| Miss::from("cannot make an empty object"))?;
        objects.push((index, object));
        state.objects[index].name = "<removed>".into();
    }
    state.in_patch = objects.iter().map(|(index, _)| *index).collect();
    // An object's first edit: rebuild its detail from where it lies. If
    // that fails, the full link records it in detail.
    let cold: Vec<String> = objects
        .iter()
        .filter(|(index, _)| state.objects[*index].detail.is_none())
        .map(|(index, _)| state.objects[*index].name.clone())
        .collect();
    let mut cold_given_up = Vec::new();
    for (index, object) in &objects {
        if state.objects[*index].detail.is_none() {
            let rebuilt = cold::detail(&state, *index, object).map_err(|reason| Miss {
                reason,
                cold: cold.clone(),
            })?;
            for key in rebuilt.gone {
                state.add(key, Resolved::Gone);
            }
            cold_given_up.extend(rebuilt.given_up);
            state.objects[*index].detail = Some(rebuilt.detail);
            state.objects[*index].ranges.clear();
        }
    }
    // Members a full link would add now: the changed objects' new needs, and
    // names they gave up that something else still uses.
    let mut given_up = pull::given_up(&state, &objects);
    given_up.extend(cold_given_up.into_iter().map(|pin| (pin.key, pin)));
    if pull::needed(&state, &objects, &given_up) {
        maps.extend(state.archives.iter().map(|(path, _)| {
            if changed.contains_key(path) {
                return None;
            }
            let file = std::fs::File::open(path).ok()?;
            // SAFETY: a read-only map of an input the relink cache proved
            // unchanged; the patch only reads it.
            unsafe { memmap2::Mmap::map(&file) }.ok()
        }));
        let archives: Vec<(&str, bald_coff_archive::Archive<'_>)> = state
            .archives
            .iter()
            .zip(&maps)
            .filter_map(|((path, _), map)| {
                let data: &[u8] = match changed.get(path) {
                    Some(data) => data.as_ref(),
                    None => map.as_deref()?,
                };
                Some((path.as_str(), bald_coff_archive::Archive::parse(data).ok()?))
            })
            .collect();
        loop {
            let pulls = pull::next(&state, &archives, &objects, &given_up)?;
            if pulls.is_empty() {
                break;
            }
            for (name, body) in pulls {
                let object = bald_coff::CoffObject::parse(name.clone(), body)
                    .map_err(|_| Miss::from("a member to pull in does not parse"))?;
                if pull::has_directives(&object) {
                    return Err(format!("{name} would be pulled in with directives").into());
                }
                state.objects.push(bald_pe_incr_state::state::ObjectState {
                    name,
                    digest: bald_pe_write_plan::coff_content_digest(&object),
                    raw: bald_pe_incr_state::state::raw_hash(body),
                    detail: Some(bald_pe_incr_state::state::ObjectDetail {
                        sections: Vec::new(),
                        pinned: Vec::new(),
                        pdb_state: Vec::new(),
                    }),
                    ranges: Vec::new(),
                });
                objects.push((state.objects.len() - 1, object));
            }
        }
        phase("pe-replace-pull");
    }
    // A given-up name some object defines now keeps its old address, as a
    // jump to its new place.
    for (key, pin) in given_up {
        let owner = objects.iter().find(|(_, object)| {
            object.symbols.iter().any(|s| {
                s.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                    && s.section_number > 0
                    && name_key(object.symbol_name(s)) == key
            })
        });
        let Some(&(index, _)) = owner else {
            return Err(Miss {
                reason: format!(
                    "a changed object no longer defines the name it had at {:#x}, which something else uses",
                    pin.rva
                ),
                cold: cold.clone(),
            });
        };
        if let Some(detail) = &mut state.objects[index].detail
            && !detail.pinned.iter().any(|p| p.key == key)
        {
            detail.pinned.push(pin.clone());
            state.moved.insert(key, pin);
        }
    }
    finish(state, objects, &headers, image, pdb, phase).map_err(|mut miss| {
        if miss.cold.is_empty() {
            miss.cold = cold;
        }
        miss
    })
}

/// Lay the changed objects out, emit them, and rebuild the image's tables
/// and the PDB.
fn finish(
    mut state: State,
    objects: Vec<(usize, bald_coff::CoffObject<'_>)>,
    headers: &Headers,
    mut image: image::Image<'_>,
    pdb: Option<PdbInput<'_>>,
    phase: &mut dyn FnMut(&str),
) -> Result<Patched, Miss> {
    // What the changed objects refer to is used from now on, by them. A
    // definition only objects of this patch refer to may move freely.
    state.in_patch = objects.iter().map(|(index, _)| *index).collect();
    for (index, object) in &objects {
        state.refer(
            *index,
            object
                .symbols
                .iter()
                .filter(|s| {
                    (s.section_number == 0
                        && s.storage_class != bald_coff_types::IMAGE_SYM_CLASS_STATIC)
                        || bald_pe_incr_state::state::refers(object, s)
                })
                .map(|s| name_key(object.symbol_name(s))),
        );
    }
    // Lay every changed object out first, so each may refer to the others'
    // new definitions.
    let mut layouts = Vec::with_capacity(objects.len());
    for (index, object) in &objects {
        let layout = place::place(&mut state, *index, object)?;
        for &key in &layout.gone_names {
            state.add(key, Resolved::Gone);
        }
        for (name, rva, out) in &layout.new_names {
            state.add(
                name_key(name),
                Resolved::Defined {
                    rva: *rva,
                    out: *out,
                },
            );
        }
        layouts.push(layout);
    }
    imports::bind(&mut state, headers, &objects, &layouts, &mut image)?;
    // Each output section's 1-based header number, for SECTION relocations.
    let numbers: Vec<u16> = state
        .outputs
        .iter()
        .map(|o| {
            headers
                .sections
                .iter()
                .position(|s| u64::from(s.rva) == o.rva)
                .map_or(0, |i| i as u16 + 1)
        })
        .collect();
    phase("pe-replace-place");
    let mut bases = Vec::new();
    let mut pdata = Vec::new();
    let mut removed = Vec::new();
    for ((_, object), layout) in objects.iter().zip(&layouts) {
        let emitted = emit::emit(&state, &numbers, object, layout, &mut image)?;
        bases.extend(emitted.bases);
        pdata.extend(emitted.pdata);
        removed.extend(layout.old_ranges.iter().copied());
        for p in &layout.placed {
            let o = &state.outputs[p.out as usize];
            removed.push((o.rva + p.off, o.rva + p.off + p.capacity));
        }
    }
    for layout in &layouts {
        emit::jumps(&state, layout, &mut image)?;
    }
    phase("pe-replace-emit");
    let removed = merged(removed);
    if guard::enabled(&state) {
        guard::rewrite(
            &mut state, &objects, &layouts, &removed, &mut image, &mut bases,
        )?;
    }
    rewrite_pdata(&mut state, headers, &mut image, &removed, &pdata)?;
    rewrite_relocs(headers, &mut image, &removed, &bases)?;
    phase("pe-replace-tables");
    for (index, object) in &objects {
        state.objects[*index].digest = bald_pe_write_plan::coff_content_digest(object);
        state.objects[*index].raw = bald_pe_incr_state::state::raw_hash(object.data);
    }
    let pdb = pdb
        .map(|pdb| {
            pdb::update(
                &state,
                headers,
                &objects,
                &layouts,
                &mut image,
                pdb.bytes,
                pdb.page_size,
                phase,
            )
        })
        .transpose()?;
    let mut next_states: rustc_hash::FxHashMap<usize, Vec<u8>> = pdb
        .as_ref()
        .map(|p| p.states.iter().cloned().collect())
        .unwrap_or_default();
    for ((index, _), mut layout) in objects.into_iter().zip(layouts) {
        if let Some(next) = next_states.remove(&index) {
            layout.detail.pdb_state = next;
        }
        state.objects[index].detail = Some(layout.detail);
    }
    let (writes, len) = image.into_writes();
    Ok(Patched {
        writes,
        len,
        pdb,
        state: state.tail(),
    })
}

/// Replace the changed objects' records in the sorted exception table.
fn rewrite_pdata(
    state: &mut State,
    headers: &Headers,
    image: &mut image::Image<'_>,
    removed: &[(u64, u64)],
    added: &[u8],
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
        .read(start, used as usize)
        .ok_or("the exception table is outside the image")?;
    let table = tables::rebuild_pdata(&old, state.pdata_record(), removed, added)
        .ok_or("the exception table is malformed")?;
    let capacity = if o.reserve.1 == 0 {
        o.size
    } else {
        o.reserve.1
    };
    if table.len() as u64 > capacity {
        return Err("the exception table's reserve is full".into());
    }
    image.write(start, &table)?;
    if table.len() < used as usize {
        image.fill(start + table.len(), used as usize - table.len(), 0)?;
    }
    let at = headers.directory_at(DIRECTORY_EXCEPTION);
    put32(image, at + 4, table.len() as u32)?;
    state.pdata = Some((out, table.len() as u64));
    Ok(())
}

/// Rebuild `.reloc`, the image's last section, which may grow or shrink.
fn rewrite_relocs(
    headers: &Headers,
    image: &mut image::Image<'_>,
    removed: &[(u64, u64)],
    added: &[(u64, u16)],
) -> Result<(), Miss> {
    let (rva, size) = headers
        .directory(image.base(), DIRECTORY_BASERELOC)
        .ok_or("unreadable headers")?;
    if size == 0 {
        return if added.is_empty() {
            Ok(())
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
        .read(start, size as usize)
        .ok_or("the base relocations are outside the image")?;
    let sites = tables::parse_relocs(&old).ok_or("the base relocations are malformed")?;
    let table =
        tables::rebuild_relocs(&sites, removed, added).ok_or("cannot encode base relocations")?;
    let raw = (table.len() as u32).next_multiple_of(headers.file_alignment.max(1));
    image.resize(start + raw as usize);
    image.write(start, &table)?;
    image.fill(start + table.len(), raw as usize - table.len(), 0)?;
    put32(image, section.at + 8, table.len() as u32)?;
    put32(image, section.at + 16, raw)?;
    put32(
        image,
        headers.directory_at(DIRECTORY_BASERELOC) + 4,
        table.len() as u32,
    )?;
    let end = (rva + table.len() as u32).next_multiple_of(headers.section_alignment.max(1));
    put32(image, headers.size_of_image_at(), end)?;
    Ok(())
}
