//! Refresh COFF debugger records using the preceding contribution ownership;
//! preserve the table for fixed geometry and rebuild after section repairs.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_STATIC};
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_tables::headers::Headers;
use rustc_hash::{FxHashMap, FxHashSet};

fn u32_at(bytes: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(bytes.get(at..at.checked_add(4)?)?.try_into().ok()?))
}
fn string(bytes: &[u8], at: usize) -> Option<Vec<u8>> {
    let rest = bytes.get(at..)?;
    Some(rest.get(..rest.iter().position(|&b| b == 0)?)?.to_vec())
}
struct Row {
    name: Vec<u8>,
    value: u32,
    section: i16,
    kind: u16,
    class: u8,
    owner: Option<usize>,
    source: bool,
}
pub struct Overlay {
    rows: Vec<Row>,
    strings: Vec<u8>,
    long_names: Vec<(usize, Vec<u8>)>,
}

pub enum Plan<'a> {
    Absent,
    Fixed { at: usize, bytes: &'a [u8] },
    Rebuild(Option<Overlay>),
}

/// Avoid reading unrelated symbols when the edited objects preserve their
/// symbol coordinates, types, selected contributions and physical addresses.
pub fn prepare<'a>(
    state: &State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    image: &'a [u8],
    guard: bool,
) -> Result<Plan<'a>, String> {
    let at = u32_at(image, headers.optional - 12).ok_or("unreadable COFF symbol pointer")? as usize;
    let flags = state.symtab_policy.first().copied().unwrap_or(0);
    if at == 0 && flags & 1 == 0 {
        return Ok(Plan::Absent);
    }
    let fixed = flags & 8 == 0
        && (flags & 1 == 0
            || !guard
                && objects.iter().zip(layouts).all(|((i, object), layout)| {
                    let old = &state.objects[*i];
                    state.symbol_shapes.get(*i) == Some(&bald_pe_incr_symbol_policy::symbol_shape(object))
                        && geometry_fixed(old.detail.as_ref(), object, layout)
                }));
    if fixed && at != 0 {
        let count = u32_at(image, headers.optional - 8).ok_or("unreadable COFF symbol count")? as usize;
        let strings = at
            .checked_add(count.checked_mul(18).ok_or("COFF record count overflows")?)
            .ok_or("COFF table overflows")?;
        let len = u32_at(image, strings).filter(|&n| n >= 4).ok_or("unreadable COFF string table")? as usize;
        let end = strings.checked_add(len).ok_or("COFF strings overflow")?;
        let bytes = image.get(at..end).ok_or("COFF overlay outside image")?;
        if end != image.len() {
            return Err("COFF overlay has an unrecognized trailer".into());
        }
        return Ok(Plan::Fixed { at, bytes });
    }
    Ok(Plan::Rebuild(capture(state, headers, image)?))
}

fn geometry_fixed(old: Option<&bald_pe_incr_model::ObjectDetail>, object: &CoffObject<'_>, layout: &Layout) -> bool {
    let Some(old) = old else {
        return false;
    };
    let Ok(roles) = bald_pe_comdat::comdat_info(object) else {
        return false;
    };
    let keys = bald_pe_incr_model::keys::section_keys(object, &roles);
    let mut previous = usize::MAX;
    object
        .symbols
        .iter()
        .filter(|s| {
            s.section_number > 0 && matches!(s.storage_class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_STATIC)
        })
        .all(|s| {
            let name = object.symbol_name(s);
            if name.is_empty() || (s.storage_class == IMAGE_SYM_CLASS_STATIC && s.aux_count != 0 && s.sym_type == 0) {
                return true;
            }
            let si = s.section_number as usize - 1;
            // A successful section proof also covers its following symbols.
            if previous == si {
                return true;
            }
            previous = si;
            let Some(key) = keys.get(si) else {
                return false;
            };
            if layout.pdata.contains(&si) {
                return false;
            }
            let a = old.sections.iter().find(|s| &s.key == key);
            let b = layout.detail.sections.iter().find(|s| &s.key == key);
            match (a, b) {
                (Some(a), Some(b)) => a.out == b.out && a.off == b.off,
                (None, None) => true,
                _ => false,
            }
        })
}
fn referred(state: &State, objects: &[(usize, CoffObject<'_>)], name: &[u8]) -> bool {
    !state.movable(name_key(name))
        || objects.iter().any(|(_, object)| {
            object.symbols.iter().any(|s| {
                s.section_number <= 0
                    && matches!(
                        s.storage_class,
                        IMAGE_SYM_CLASS_EXTERNAL | bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    )
                    && object.symbol_name(s) == name
            })
        })
}

fn raw_end(headers: &Headers, image: &Image<'_>) -> Result<usize, String> {
    let count = image.read(headers.optional - 18, 2).ok_or("unreadable section count")?;
    let count = u16::from_le_bytes(count[..].try_into().unwrap()) as usize;
    let first = headers.sections.first().ok_or("no section headers")?.at;
    let raw = image.read(first, count * 40).ok_or("unreadable section headers")?;
    let mut end = u32_at(image.base(), headers.optional + 60).ok_or("unreadable header size")? as usize;
    for row in raw.as_chunks::<40>().0 {
        end = end.max((u64::from(u32_at(row, 20).unwrap()) + u64::from(u32_at(row, 16).unwrap())) as usize);
    }
    Ok(end)
}

pub fn apply(
    plan: Plan<'_>,
    state: &State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    imported: &[(Vec<u8>, u64, u32)],
    image: &mut Image<'_>,
) -> Result<(), String> {
    let overlay = match plan {
        Plan::Absent => return Ok(()),
        Plan::Rebuild(overlay) => overlay,
        Plan::Fixed { at, bytes } if imported.is_empty() => {
            let end = raw_end(headers, image)?;
            let len = end.checked_add(bytes.len()).ok_or("COFF overlay size overflow")?;
            if at != end || image.len() != len || image.read(end, bytes.len()).as_deref() != Some(bytes) {
                image.resize(len);
                image.write(end, bytes)?;
                image.write(
                    headers.optional - 12,
                    &u32::try_from(end).map_err(|_| "COFF overlay starts beyond 4 GiB")?.to_le_bytes(),
                )?;
            }
            return Ok(());
        }
        Plan::Fixed { .. } => capture(state, headers, image.base())?,
    };
    rewrite(overlay, state, headers, objects, layouts, imported, image)
}

fn old_owners(state: &State) -> Vec<(u64, u64, usize)> {
    let mut ranges = Vec::new();
    for (owner, object) in state.objects.iter().enumerate() {
        let mut add = |out: u32, off: u64, len: u64| {
            if len == 0 {
                return;
            }
            let start = state.outputs[(out & !bald_pe_incr_model::FIXED_RUN) as usize].rva + off;
            ranges.push((start, start + len.max(1), owner));
        };
        if let Some(detail) = &object.detail {
            for s in &detail.sections {
                add(s.out, s.off, s.capacity);
            }
        } else {
            for &(out, off, len) in &object.ranges {
                add(out, off, len);
            }
        }
    }
    ranges.sort_unstable();
    ranges
}
fn old_owner(owners: &[(u64, u64, usize)], rva: u64) -> Option<usize> {
    let last = owners.partition_point(|r| r.0 <= rva).checked_sub(1)?;
    let first = owners[..last].partition_point(|r| r.0 < owners[last].0);
    owners[first..=last].iter().filter(|r| rva < r.1).map(|r| r.2).min()
}

/// A zero-count overlay still owns the long section-name strings.
fn capture(state: &State, headers: &Headers, image: &[u8]) -> Result<Option<Overlay>, String> {
    let at = u32_at(image, headers.optional - 12).ok_or("unreadable COFF symbol pointer")? as usize;
    if at == 0 {
        return Ok((!state.symtab_policy.is_empty()).then(|| Overlay {
            rows: Vec::new(),
            strings: vec![0; 4],
            long_names: Vec::new(),
        }));
    }
    let count = u32_at(image, headers.optional - 8).ok_or("unreadable COFF symbol count")? as usize;
    let records_end = count.checked_mul(18).and_then(|n| at.checked_add(n)).ok_or("COFF symbol count overflows")?;
    let len = u32_at(image, records_end).filter(|&n| n >= 4).ok_or("unreadable COFF string table")? as usize;
    let strings = image
        .get(records_end..records_end.checked_add(len).ok_or("COFF strings overflow")?)
        .ok_or("COFF strings outside image")?
        .to_vec();
    let metadata = bald_pe_incr_symbol_policy::decode(&state.symtab_policy)?;
    let linker_keys = &metadata.linker;
    let owners = old_owners(state);
    let pins: FxHashMap<_, _> = state
        .objects
        .iter()
        .enumerate()
        .flat_map(|(i, o)| o.detail.iter().flat_map(move |d| d.pinned.iter().map(move |p| (p.key, i))))
        .collect();
    let mut rows = Vec::with_capacity(count);
    for index in 0..count {
        let row = image.get(at + index * 18..at + (index + 1) * 18).ok_or("COFF record outside image")?;
        if row[17] != 0 {
            return Err("COFF overlay has unsupported auxiliary records".into());
        }
        let name = if row[..4] == [0; 4] {
            string(&strings, u32_at(row, 4).ok_or("bad COFF name")? as usize).ok_or("bad COFF string offset")?
        } else {
            row[..8].split(|&b| b == 0).next().unwrap().to_vec()
        };
        let value = u32_at(row, 8).unwrap();
        let section = i16::from_le_bytes(row[12..14].try_into().unwrap());
        let source = row[16] == IMAGE_SYM_CLASS_STATIC
            || matches!(state.resolve(&name), Some(Resolved::Defined { .. }))
                && !linker_keys.contains(&name_key(&name))
            || pins.contains_key(&name_key(&name));
        let owner = if section > 0 && source {
            let header = headers.sections.get(section as usize - 1).ok_or("bad COFF symbol section")?;
            if row[16] == IMAGE_SYM_CLASS_EXTERNAL {
                // External ownership is a definition/name relation. Boundary
                // labels can share the next object's first byte.
                pins.get(&name_key(&name)).copied()
            } else {
                old_owner(&owners, u64::from(header.rva) + u64::from(value))
            }
        } else {
            None
        };
        if row[16] == IMAGE_SYM_CLASS_STATIC && owner.is_none() {
            return Err("COFF local symbol has no contribution owner".into());
        }
        rows.push(Row {
            source,
            name,
            value,
            section,
            kind: u16::from_le_bytes(row[14..16].try_into().unwrap()),
            class: row[16],
            owner,
        });
    }
    let mut long_names = Vec::new();
    for header in &headers.sections {
        if header.name[0] != b'/' {
            continue;
        }
        let text = header.name[1..].split(|&b| b == 0).next().unwrap();
        let offset =
            std::str::from_utf8(text).ok().and_then(|s| s.parse().ok()).ok_or("bad long section-name offset")?;
        long_names.push((header.at, string(&strings, offset).ok_or("bad long section name")?));
    }
    Ok(Some(Overlay { rows, strings: vec![0; 4], long_names }))
}

fn locate(headers: &Headers, state: &State, rva: u64) -> Option<(u32, i16)> {
    headers.sections.iter().enumerate().find_map(|(i, s)| {
        let size =
            state.outputs.iter().find(|o| o.rva == u64::from(s.rva)).map_or(u64::from(s.virtual_size), |o| o.size);
        if u64::from(s.rva) <= rva && rva < u64::from(s.rva) + size.max(1) {
            Some((u32::try_from(rva - u64::from(s.rva)).ok()?, i16::try_from(i + 1).ok()?))
        } else {
            None
        }
    })
}

fn locate_definition(headers: &Headers, state: &State, rva: u64, out: u32) -> Option<(u32, i16)> {
    let output = state.outputs.get(out as usize)?;
    let number = headers.sections.iter().position(|s| u64::from(s.rva) == output.rva)?;
    Some((u32::try_from(rva.checked_sub(output.rva)?).ok()?, i16::try_from(number + 1).ok()?))
}

/// New GNU sections acquire their linker-script bounds as well as storage.
/// Existing definitions (including input overrides) keep their bindings.
pub fn refresh_bounds(state: &mut State) {
    if state.symtab_policy.first().copied().unwrap_or(0) & 8 == 0 {
        return;
    }
    let mut added = Vec::new();
    for (section, start, end) in bounds() {
        if let Some((out, output)) = state.outputs.iter().enumerate().find(|(_, o)| o.name == section && o.rva != 0) {
            for (name, rva) in [(start, output.rva), (end, output.rva + output.size)] {
                if state.resolve(name).is_none() {
                    added.push((name_key(name), Resolved::Defined { rva, out: out as u32 }));
                }
            }
        }
    }
    for (key, resolved) in added {
        state.add(key, resolved);
    }
}
/// Present zero-length input sections retain GNU bounds, as in a full link.
/// Spare output storage alone does not keep bounds alive.
/// Prove retirement against the recorded users and this patch's references.
// Keep absent-feature checks in the caller: entering the full repair routine
// needlessly faults in its code and stack on ordinary warm links.
#[inline(always)]
pub fn retire_bounds(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    synthetic: &[u32],
) -> Result<(), String> {
    if state.symtab_policy.first().copied().unwrap_or(0) & 8 == 0 {
        return Ok(());
    }
    retire_bounds_present(state, objects, layouts, synthetic)
}

#[inline(never)]
fn retire_bounds_present(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    synthetic: &[u32],
) -> Result<(), String> {
    if state.symtab_policy.first().copied().unwrap_or(0) & 8 == 0 {
        return Ok(());
    }
    let metadata = bald_pe_incr_symbol_policy::decode(&state.symtab_policy)?;
    let flags = metadata.flags;
    let identities = &metadata.linker;
    let mut live: FxHashSet<_> = synthetic.iter().copied().collect();
    for (index, object) in state.objects.iter().enumerate().filter(|(i, _)| !state.in_patch.contains(i)) {
        let _ = index;
        if let Some(detail) = &object.detail {
            live.extend(detail.sections.iter().map(|s| s.out & !bald_pe_incr_model::FIXED_RUN));
        } else {
            live.extend(object.ranges.iter().filter(|r| r.2 != 0).map(|r| r.0 & !bald_pe_incr_model::FIXED_RUN));
        }
    }
    for layout in layouts {
        live.extend(layout.detail.sections.iter().map(|s| s.out));
    }
    let pinned: FxHashSet<_> = state
        .objects
        .iter()
        .flat_map(|o| o.detail.iter().flat_map(|d| d.pinned.iter().map(|p| p.key)))
        .chain(layouts.iter().flat_map(|l| l.detail.pinned.iter().map(|p| p.key)))
        .collect();
    for (section, start, end) in bounds() {
        if !state.outputs.iter().enumerate().any(|(i, o)| o.name == section && live.contains(&(i as u32))) {
            for name in [start, end] {
                let key = name_key(name);
                let source = if flags & 1 != 0 {
                    !identities.contains(&key)
                        && state.names.search(key).is_ok_and(|i| {
                            matches!(state.names.at(i).1, Resolved::Defined { .. } | Resolved::Absolute(_))
                        })
                } else {
                    identities.contains(&key)
                };
                let absolute =
                    state.names.search(key).is_ok_and(|i| matches!(state.names.at(i).1, Resolved::Absolute(_)));
                if state.resolve(name).is_none() || source || absolute || pinned.contains(&key) {
                    continue;
                }
                let now_referred = objects.iter().any(|(_, object)| {
                    object.symbols.iter().any(|s| s.section_number == 0 && object.symbol_name(s) == name)
                });
                if !state.movable(key) || now_referred {
                    return Err("an empty GNU output still has referenced section bounds".into());
                }
                state.add(key, Resolved::Gone);
            }
        }
    }
    Ok(())
}

fn bounds() -> [(&'static [u8], &'static [u8], &'static [u8]); 3] {
    [
        (b".data", b"__data_start__", b"__data_end__"),
        (b".bss", b"__bss_start__", b"__bss_end__"),
        (b".tls", b"___tls_start__", b"___tls_end__"),
    ]
}

/// Preserve unaffected rows and long-name offsets. Replaced owners provide
/// their selected source symbols anew; linker rows follow current resolution.
fn rewrite(
    overlay: Option<Overlay>,
    state: &State,
    headers: &Headers,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    imported: &[(Vec<u8>, u64, u32)],
    image: &mut Image<'_>,
) -> Result<(), String> {
    let Some(mut overlay) = overlay else {
        return Ok(());
    };
    let metadata = bald_pe_incr_symbol_policy::decode(&state.symtab_policy)?;
    let policy = metadata.flags;
    let retain = &metadata.retain;
    let selected = |name: &[u8]| policy & 1 != 0 && (policy & 4 == 0 || retain.contains(name));
    let changed: FxHashMap<_, _> = objects.iter().zip(layouts).map(|((i, _), layout)| (*i, layout)).collect();
    let replaced: FxHashSet<_> = objects
        .iter()
        .zip(layouts)
        .flat_map(|((_, object), layout)| {
            object
                .symbols
                .iter()
                .enumerate()
                .filter(|(i, s)| {
                    s.section_number > 0
                        && s.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && layout.actual[*i] != bald_pe_write_plan::NO_RVA
                })
                .map(|(_, s)| name_key(object.symbol_name(s)))
        })
        .collect();
    overlay.rows.retain(|row| {
        if row.source && row.owner.is_none() && replaced.contains(&name_key(&row.name)) {
            return false;
        }
        let Some(layout) = row.owner.and_then(|i| changed.get(&i)) else {
            return true;
        };
        let rva = headers.sections.get(row.section as usize - 1).map(|s| u64::from(s.rva) + u64::from(row.value));
        // Shared COMDAT storage retained for untouched users remains live.
        rva.is_some_and(|rva| !layout.old_ranges.iter().any(|&(a, b)| a <= rva && rva < b))
    });
    overlay.rows.retain_mut(|row| {
        if row.class != IMAGE_SYM_CLASS_EXTERNAL || row.owner.is_some() {
            return true;
        }
        if !row.source
            && policy & 16 != 0
            && !metadata.absolute.contains(&name_key(&row.name))
            && !referred(state, objects, &row.name)
        {
            return false;
        }
        match state.resolve(&row.name) {
            Some(Resolved::Gone) => false,
            Some(Resolved::Absolute(value)) => {
                row.value = value as u32;
                row.section = -1;
                true
            }
            Some(Resolved::Defined { rva, out }) => {
                if let Some((value, section)) = locate_definition(headers, state, rva, out) {
                    row.value = value;
                    row.section = section;
                    true
                } else {
                    false
                }
            }
            Some(Resolved::Address(rva)) => {
                if let Some((value, section)) = locate(headers, state, rva) {
                    row.value = value;
                    row.section = section;
                    true
                } else {
                    false
                }
            }
            None => !state
                .added
                .binary_search_by_key(&name_key(&row.name), |entry| entry.key)
                .is_ok_and(|i| state.added[i].resolved() == Resolved::Gone),
        }
    });
    let mut listed: FxHashSet<_> =
        overlay.rows.iter().filter(|r| r.class == IMAGE_SYM_CLASS_EXTERNAL).map(|r| r.name.clone()).collect();
    for ((owner, object), layout) in objects.iter().zip(layouts) {
        let mut at = 0;
        while at < object.symbols.len() {
            let index = at;
            let s = &object.symbols[index];
            at += 1 + usize::from(s.aux_count);
            let class = s.storage_class;
            if s.section_number <= 0
                || !(class == IMAGE_SYM_CLASS_EXTERNAL || class == IMAGE_SYM_CLASS_STATIC && policy & 2 == 0)
            {
                continue;
            }
            let name = object.symbol_name(s);
            if name.is_empty()
                || (class == IMAGE_SYM_CLASS_STATIC && s.aux_count != 0 && s.sym_type == 0)
                || !selected(name)
            {
                continue;
            }
            let si = s.section_number as usize - 1;
            if !layout.placed.iter().any(|p| p.section == si) && !layout.pdata.contains(&si) {
                continue;
            }
            if class == IMAGE_SYM_CLASS_EXTERNAL && listed.contains(name) {
                continue;
            }
            let rva = layout.actual[index];
            if rva == bald_pe_write_plan::NO_RVA {
                continue;
            }
            let Some((value, section)) = locate(headers, state, rva) else {
                continue;
            };
            if state.outputs.iter().any(|o| {
                o.name.starts_with(b".debug_") && o.rva == u64::from(headers.sections[section as usize - 1].rva)
            }) {
                continue;
            }
            overlay.rows.push(Row {
                name: name.to_vec(),
                value,
                section,
                kind: s.sym_type,
                class,
                owner: Some(*owner),
                source: true,
            });
            if class == IMAGE_SYM_CLASS_EXTERNAL {
                listed.insert(name.to_vec());
            }
        }
    }
    // A direct-import/IAT alias transition can expose an already bound name;
    // it need not allocate a new directory entry to change the symbol table.
    if policy & 16 != 0 {
        for (_, object) in objects {
            for s in object.symbols.iter().filter(|s| {
                s.section_number <= 0
                    && matches!(
                        s.storage_class,
                        IMAGE_SYM_CLASS_EXTERNAL | bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    )
            }) {
                let name = object.symbol_name(s);
                if !selected(name) || listed.contains(name) {
                    continue;
                }
                let key = name_key(name);
                let Some(resolved) = state.resolve(name) else {
                    continue;
                };
                let new_import = matches!(resolved, Resolved::Address(_))
                    && state
                        .added
                        .binary_search_by_key(&key, |entry| entry.key)
                        .is_ok_and(|i| matches!(state.added[i].resolved(), Resolved::Address(_)));
                if !metadata.linker.contains(&key)
                    && !new_import
                    && s.storage_class != bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
                {
                    continue;
                }
                let (value, section) = match resolved {
                    Resolved::Defined { rva, out } => match locate_definition(headers, state, rva, out) {
                        Some(x) => x,
                        None => continue,
                    },
                    Resolved::Address(rva) => match locate(headers, state, rva) {
                        Some(x) => x,
                        None => continue,
                    },
                    Resolved::Absolute(value) => (value as u32, -1),
                    Resolved::Gone => continue,
                };
                let kind = if matches!(resolved, Resolved::Address(_)) {
                    state.importable.names.binary_search_by_key(&key, |entry| entry.0).ok().map_or(
                        if name.starts_with(b"__imp_") { 0 } else { 0x20 },
                        |i| {
                            if state.importable.names[i].1 & 1 != 0 { 0x20 } else { 0 }
                        },
                    )
                } else {
                    0
                };
                overlay.rows.push(Row {
                    name: name.to_vec(),
                    value,
                    section,
                    kind,
                    class: IMAGE_SYM_CLASS_EXTERNAL,
                    owner: None,
                    source: false,
                });
                listed.insert(name.to_vec());
            }
        }
    }
    for (name, rva, _) in imported {
        if !selected(name) || listed.contains(name) || policy & 16 != 0 && !referred(state, objects, name) {
            continue;
        }
        if let Some((value, section)) = locate(headers, state, *rva) {
            overlay.rows.push(Row {
                name: name.clone(),
                value,
                section,
                kind: if state
                    .importable
                    .names
                    .binary_search_by_key(&name_key(name), |entry| entry.0)
                    .is_ok_and(|at| state.importable.names[at].1 & 1 != 0)
                    && matches!(state.resolve(name), Some(Resolved::Address(_)))
                {
                    0x20
                } else {
                    0
                },
                class: IMAGE_SYM_CLASS_EXTERNAL,
                owner: None,
                source: false,
            });
            listed.insert(name.clone());
        }
    }
    if policy & 8 != 0 {
        for (_, start, end) in bounds() {
            for name in [start, end] {
                if !selected(name) || listed.contains(name) {
                    continue;
                }
                if let Some(Resolved::Defined { rva, out }) = state.resolve(name)
                    && let Some((value, section)) = locate_definition(headers, state, rva, out)
                {
                    overlay.rows.push(Row {
                        name: name.to_vec(),
                        value,
                        section,
                        kind: 0,
                        class: IMAGE_SYM_CLASS_EXTERNAL,
                        owner: None,
                        source: false,
                    });
                    listed.insert(name.to_vec());
                }
            }
        }
    }
    overlay.rows.sort_by(|a, b| {
        a.owner
            .unwrap_or(usize::MAX)
            .cmp(&b.owner.unwrap_or(usize::MAX))
            .then_with(|| if a.owner.is_none() { a.name.cmp(&b.name) } else { std::cmp::Ordering::Equal })
    });
    for (at, name) in &overlay.long_names {
        let text = format!("/{}", overlay.strings.len());
        if text.len() > 8 {
            return Err("COFF section-name offset exceeds header field".into());
        }
        let mut bytes = [0u8; 8];
        bytes[..text.len()].copy_from_slice(text.as_bytes());
        image.write(*at, &bytes)?;
        overlay.strings.extend_from_slice(name);
        overlay.strings.push(0);
    }
    let mut records = Vec::with_capacity(overlay.rows.len() * 18);
    for row in &overlay.rows {
        let mut bytes = [0u8; 18];
        if row.name.len() <= 8 {
            bytes[..row.name.len()].copy_from_slice(&row.name);
        } else {
            let offset = u32::try_from(overlay.strings.len()).map_err(|_| "COFF strings exceed 4 GiB")?;
            bytes[4..8].copy_from_slice(&offset.to_le_bytes());
            overlay.strings.extend_from_slice(&row.name);
            overlay.strings.push(0);
        }
        bytes[8..12].copy_from_slice(&row.value.to_le_bytes());
        bytes[12..14].copy_from_slice(&row.section.to_le_bytes());
        bytes[14..16].copy_from_slice(&row.kind.to_le_bytes());
        bytes[16] = row.class;
        records.extend_from_slice(&bytes);
    }
    let size = u32::try_from(overlay.strings.len()).map_err(|_| "COFF strings exceed 4 GiB")?;
    overlay.strings[..4].copy_from_slice(&size.to_le_bytes());
    // Tables can have resized or retired .reloc since capture. Read the live
    // headers, keeping the overlay immediately after all current raw sections.
    let end = raw_end(headers, image)?;
    if overlay.rows.is_empty() && overlay.long_names.is_empty() {
        image.resize(end);
        image.write(headers.optional - 12, &[0; 8])?;
        return Ok(());
    }
    let pointer = u32::try_from(end).map_err(|_| "COFF overlay starts beyond 4 GiB")?;
    let count = u32::try_from(overlay.rows.len()).map_err(|_| "too many COFF symbols")?;
    image.resize(
        end.checked_add(records.len())
            .and_then(|n| n.checked_add(overlay.strings.len()))
            .ok_or("COFF overlay size overflow")?,
    );
    image.write(end, &records)?;
    image.write(end + records.len(), &overlay.strings)?;
    image.write(headers.optional - 12, &pointer.to_le_bytes())?;
    image.write(headers.optional - 8, &count.to_le_bytes())?;
    Ok(())
}

#[cfg(test)]
mod geometry_tests;

/// GNU linker public names whose current membership follows generated storage.
pub fn public_names() -> [&'static [u8]; 24] {
    [
        b"__data_start__",
        b"__data_end__",
        b"__bss_start__",
        b"__bss_end__",
        b"___tls_start__",
        b"___tls_end__",
        b"__IAT_start__",
        b"__IAT_end__",
        b"__RUNTIME_PSEUDO_RELOC_LIST__",
        b"___RUNTIME_PSEUDO_RELOC_LIST__",
        b"__RUNTIME_PSEUDO_RELOC_LIST_END__",
        b"___RUNTIME_PSEUDO_RELOC_LIST_END__",
        b"__rt_psrelocs_start",
        b"__rt_psrelocs_end",
        b"__guard_fids_table",
        b"___guard_fids_table",
        b"__guard_iat_table",
        b"___guard_iat_table",
        b"__guard_longjmp_table",
        b"___guard_longjmp_table",
        b"__guard_eh_cont_table",
        b"___guard_eh_cont_table",
        b"__safe_se_handler_table",
        b"___safe_se_handler_table",
    ]
}
pub fn public_bounds(state: &State) -> Vec<(Vec<u8>, u64, u32)> {
    if state.symtab_policy.first().copied().unwrap_or(0) & 8 == 0 {
        return Vec::new();
    }
    public_names()
        .into_iter()
        .filter_map(|name| match state.resolve(name) {
            Some(Resolved::Defined { rva, out }) => Some((name.to_vec(), rva, out)),
            _ => None,
        })
        .collect()
}
/// Refresh GNU IAT bounds, including an empty retained `.idata`; input definitions win.
pub fn refresh_iat(state: &mut State, headers: &Headers, image: &Image<'_>) -> Result<Vec<u128>, String> {
    let policy = bald_pe_incr_symbol_policy::decode(&state.symtab_policy)?;
    if policy.flags & 8 == 0 {
        return Ok(Vec::new());
    }
    let (rva, size) = current_iat(headers, image)?;
    let empty = (size == 0)
        .then(|| state.outputs.iter().enumerate().find(|(_, out)| out.name == b".idata" && out.rva != 0))
        .flatten()
        .map(|(out, output)| Resolved::Defined { rva: output.rva + output.size, out: out as u32 });
    let mut changes = Vec::new();
    for (name, address) in [(b"__IAT_start__".as_slice(), rva), (b"__IAT_end__".as_slice(), rva + size)] {
        let key = name_key(name);
        let source = if policy.flags & 1 != 0 {
            !policy.linker.contains(&key) && state.names.search(key).is_ok()
        } else {
            policy.linker.contains(&key)
        };
        if source {
            continue;
        }
        let value = if size == 0 {
            empty.unwrap_or(Resolved::Gone)
        } else {
            let out = state
                .outputs
                .iter()
                .position(|o| o.rva <= rva && rva < o.rva + o.size)
                .ok_or("current IAT has no output section")?;
            Resolved::Defined { rva: address, out: out as u32 }
        };
        if state.resolve_key(key).unwrap_or(Resolved::Gone) != value {
            changes.push((key, value));
        }
    }
    drop(policy);
    let keys = changes.iter().map(|&(key, _)| key).collect();
    for (key, value) in changes {
        state.add(key, value);
    }
    Ok(keys)
}

// New incremental import tables may live outside the original IAT directory
// in writable reserves. Derive debugger bounds from the current descriptors.
fn current_iat(headers: &Headers, image: &Image<'_>) -> Result<(u64, u64), String> {
    let read = |rva, size| {
        let at = headers.file_offset(rva).ok_or("import table has no raw storage")?;
        image.read(at as usize, size).map(|b| b.into_owned()).ok_or("unreadable import table")
    };
    let dir = image.read(headers.directory_at(1), 8).ok_or("unreadable import directory")?;
    let rva = u64::from(u32_at(&dir, 0).ok_or("missing import RVA")?);
    let size = u32_at(&dir, 4).ok_or("missing import size")? as usize;
    if rva == 0 || size == 0 {
        return Ok((0, 0));
    }
    let directory = read(rva, size)?;
    let width = if headers.pe32 { 4 } else { 8 };
    let mut bounds = None::<(u64, u64)>;
    for row in bald_pe_incr_tables::imports::descriptors(&directory).as_chunks::<20>().0 {
        let address = u64::from(u32_at(row, 16).ok_or("missing IAT RVA")?);
        let lookup = u64::from(u32_at(row, 0).ok_or("missing import lookup RVA")?);
        let lookup = if lookup == 0 { address } else { lookup };
        let mut count = 0u64;
        loop {
            let entry = read(lookup.checked_add(count * width).ok_or("import lookup overflows")?, width as usize)?;
            count += 1;
            if entry.iter().all(|&byte| byte == 0) {
                break;
            }
        }
        let end = address.checked_add(count * width).ok_or("IAT extent overflows")?;
        bounds = Some(bounds.map_or((address, end), |(first, last)| (first.min(address), last.max(end))));
    }
    Ok(bounds.map_or((0, 0), |(first, end)| (first, end - first)))
}
