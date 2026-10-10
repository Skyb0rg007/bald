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
use bald_pe_incr_tables::headers::{DIRECTORY_EXCEPTION, Headers};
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

/// Each output section's 1-based number in the section headers, or 0 if the
/// headers no longer list it.
fn section_numbers(state: &State, headers: &Headers) -> Vec<u16> {
    state
        .outputs
        .iter()
        .map(|o| {
            headers
                .sections
                .iter()
                .position(|s| u64::from(s.rva) == o.rva)
                .map_or(0, |i| i as u16 + 1)
        })
        .collect()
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
    /// GNU ld's rule for public functions (`ModuleMetadata::code_publics`).
    pub code_publics: bool,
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
    let mut state = State::decode(encoded).ok_or("the re-placing state is unreadable")?;
    // The relink cache proves the output is the last link's; the state may
    // be older, if a link failed to replace it.
    let chunks = image::chunk_hashes(output);
    if image::digest_of(output.len(), &chunks) != state.image_hash {
        return Err("the re-placing state does not describe the output".into());
    }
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
                directives: 0,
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
    // Names the patch's objects stop defining, which nothing else used.
    let mut retired = rustc_hash::FxHashSet::default();
    for (index, object) in &objects {
        if state.objects[*index].detail.is_none() {
            let rebuilt = cold::detail(&state, *index, object).map_err(|reason| Miss {
                reason,
                cold: cold.clone(),
            })?;
            for key in rebuilt.gone {
                state.add(key, Resolved::Gone);
                retired.insert(key);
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
                    directives: 0,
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
    // jump to its new place or, for data, its new place in the old slot.
    state.vacated = pull::vacated(&state, &objects, &given_up);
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
                cold,
            });
        };
        if let Some(detail) = &mut state.objects[index].detail
            && !detail.pinned.iter().any(|p| p.key == key)
        {
            detail.pinned.push(pin.clone());
            state.moved.insert(key, pin);
        }
    }
    let tables = Tables {
        headers: &headers,
        chunks: &chunks,
        retired,
    };
    finish(state, objects, tables, image, pdb, phase).map_err(|mut miss| {
        if miss.cold.is_empty() {
            miss.cold = cold;
        }
        miss
    })
}

/// What `finish` needs besides the state and objects: the image's headers,
/// its chunk hashes (`image::chunk_hashes`), and the names the patch
/// retires.
struct Tables<'a> {
    headers: &'a Headers,
    chunks: &'a [u128],
    retired: rustc_hash::FxHashSet<u128>,
}

/// Lay the changed objects out, emit them, and rebuild the image's tables
/// and the PDB.
fn finish(
    mut state: State,
    objects: Vec<(usize, bald_coff::CoffObject<'_>)>,
    mut tables: Tables<'_>,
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
            tables.retired.insert(key);
        }
        for (name, rva, out, _) in &layout.new_names {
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
    let imported = imports::bind(&mut state, tables.headers, &objects, &layouts, &mut image)?;
    // Each output section's 1-based header number, for SECTION relocations.
    let numbers = section_numbers(&state, tables.headers);
    phase("pe-replace-place");
    let mut bases = Vec::new();
    let mut pdata = Vec::new();
    let mut removed = Vec::new();
    // Clear every freed slot before writing any: one object's data may take
    // another's.
    for layout in &layouts {
        emit::clear(&state, layout, &mut image)?;
    }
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
    rewrite_pdata(&mut state, tables.headers, &mut image, &removed, &pdata)?;
    bald_pe_incr_directories::relocs::rewrite(tables.headers, &mut image, &removed, &bases)?;
    phase("pe-replace-tables");
    for (index, object) in &objects {
        state.objects[*index].digest = bald_pe_write_plan::coff_content_digest(object);
    }
    let pdb = pdb
        .map(|pdb| {
            pdb::update(
                &state,
                tables.headers,
                &objects,
                &layouts,
                &mut image,
                &pdb,
                &tables.retired,
                &imported,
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
    state.image_hash = image.digest(tables.chunks);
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
