//! Reflow only ordered TLS/callback groups whose source geometry changed.
use bald_pe_incr_sections::backing;
mod bounds;
pub mod content;
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SCN_CNT_UNINITIALIZED_DATA, align_of_characteristics};
use bald_pe_incr_model::{SectionState, keys::section_keys};
use bald_pe_incr_ordered_state::{CALLBACKS, Owner, Row, TLS, group, namespace, tracked_group};
use bald_pe_incr_state::state::State;
use bald_relink_reason::{Decline, Kind};
use rustc_hash::{FxHashMap, FxHashSet};

fn geometry(oi: usize, object: &CoffObject<'_>, keys: &[Vec<u8>], registries: &[Vec<u8>]) -> Owner {
    let mut bytes: [Vec<u8>; 2] = std::array::from_fn(|_| Vec::new());
    let mut groups = 0;
    for (si, header) in object.sections.iter().enumerate() {
        let name = object.section_name_at(si);
        if let Some(id) = tracked_group(name, registries) {
            groups |= 1 << id;
            bald_cache_codec::write_blob(&mut bytes[id], name);
            bald_cache_codec::write_blob(&mut bytes[id], &keys[si]);
            for value in [header.size_of_raw_data, header.virtual_size, header.characteristics] {
                bytes[id].extend_from_slice(&value.to_le_bytes());
            }
        }
    }
    Owner {
        id: oi as u32,
        groups,
        shapes: bytes.map(|b| if b.is_empty() { [0; 16] } else { twox_hash::XxHash3_128::oneshot(&b).to_le_bytes() }),
    }
}

/// Request all unchanged contributors before attempting a changed group. The
/// driver reads them through its existing digest-proved source loader.
pub fn affected(state: &mut State, objects: &[(usize, CoffObject<'_>)]) -> Result<Vec<u32>, Decline> {
    if state.ordered.is_none() {
        if !objects
            .iter()
            .any(|(_, o)| (0..o.sections.len()).any(|si| tracked_group(o.section_name_at(si), &state.groups).is_some()))
        {
            return Ok(Vec::new());
        }
        state.ordered =
            Some(Box::new(bald_pe_incr_ordered_state::Groups::new(bald_pe_incr_ordered_state::Proof::default())));
    }
    let groups = state.ordered.as_ref().unwrap();
    let mut active = 0;
    for (oi, object) in objects {
        let old = groups.owner(*oi as u32).ok_or("ordered owner proof is unreadable")?;
        if old.is_none() && !(0..object.sections.len()).any(|si| group(object.section_name_at(si)).is_some()) {
            continue;
        }
        let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
        let now = geometry(*oi, object, &section_keys(object, &roles), &state.groups);
        for id in 0..2 {
            if old.map_or([0; 16], |o| o.shapes[id]) != now.shapes[id] {
                active |= 1 << id;
            }
        }
    }
    // GNU's CRT markers are linker-script symbols whose users may be in cold
    // objects. Body edits retain their coordinates; changing table geometry
    // needs the full script-symbol replay before those users can be rebound.
    if active & (1 << CALLBACKS) != 0
        && state.symtab_policy.first().copied().unwrap_or(0) & 8 != 0
        && state.merges.iter().any(|(name, out)| name == b".CRT" && state.outputs[*out as usize].name == b".rdata")
    {
        return Err("GNU CRT geometry changed its linker-script bounds".into());
    }
    let cold_ordered = objects
        .iter()
        .any(|(oi, _)| state.objects[*oi].detail.is_none() && groups.owner(*oi as u32).flatten().is_some());
    if active == 0 && !cold_ordered {
        return Ok(Vec::new());
    }
    let participants =
        groups.participants(active, state.objects.len()).ok_or("ordered participant proof is unreadable")?;
    let missing: Vec<_> = participants.into_iter().filter(|oi| !state.in_patch.contains(&(*oi as usize))).collect();
    if !missing.is_empty() {
        return Ok(missing);
    }
    let mut previous = Vec::new();
    for id in 0..2 {
        let mut rows = if active & (1 << id) != 0 {
            groups.proof.rows(id).ok_or("ordered placement proof is unreadable")?
        } else {
            let mut rows = Vec::new();
            for (oi, _) in objects.iter().filter(|(oi, _)| state.objects[*oi].detail.is_none()) {
                rows.extend(
                    groups.proof.owner_rows(*oi as u32, id).ok_or("ordered owner placement proof is unreadable")?,
                );
            }
            rows
        };
        rows.retain(|row| !groups.updates.contains_key(&row.owner));
        for rows_by_group in groups.changed_rows.values() {
            rows.extend(rows_by_group[id].iter().cloned());
        }
        if rows.iter().any(|r| r.owner as usize >= state.objects.len() || r.output as usize >= state.outputs.len()) {
            return Err("ordered contribution has invalid ownership".into());
        }
        rows.retain(|row| {
            active & (1 << id) != 0
                || state.in_patch.contains(&(row.owner as usize)) && state.objects[row.owner as usize].detail.is_none()
        });
        for row in &mut rows {
            let object = state.objects.get(row.owner as usize).ok_or("ordered contributor is missing")?;
            if let Some(detail) = &object.detail {
                let slot = detail
                    .sections
                    .iter()
                    .find(|s| s.key == row.key)
                    .ok_or("ordered contribution has no current slot")?;
                row.output = slot.out;
                row.offset = slot.off;
                row.len = slot.capacity;
            }
        }
        previous.extend(rows);
    }
    let groups = state.ordered.as_mut().unwrap();
    groups.active = active;
    groups.previous = previous;
    Ok(Vec::new())
}

/// Apply the same name/input/section ordering as the full writer, keeping
/// TLS within its mapped extent and callbacks within their owned reserve.
pub fn project(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    headers: &bald_pe_incr_tables::headers::Headers,
    image: &mut bald_pe_incr_image::image::Image<'_>,
) -> Result<Option<bald_pe_incr_tables::headers::Headers>, Decline> {
    let Some(groups) = state.ordered.as_ref().filter(|g| g.active != 0) else {
        return Ok(None);
    };
    let active = groups.active;
    let mut rows: [Vec<Row>; 2] = std::array::from_fn(|_| Vec::new());
    let mut shapes = Vec::new();
    for (oi, object) in objects {
        let roles = bald_pe_comdat::comdat_info(object).map_err(|e| e.to_string())?;
        let keys = section_keys(object, &roles);
        let detail = state.objects[*oi].detail.as_ref().ok_or("ordered source has no placement record")?;
        let old: FxHashMap<&[u8], &SectionState> = detail.sections.iter().map(|s| (s.key.as_slice(), s)).collect();
        let own: FxHashSet<_> = detail.pinned.iter().map(|p| p.key).collect();
        let keep = bald_pe_incr_select::selection(object, &roles, &keys, &old, &own, state)?;
        let shape = geometry(*oi, object, &keys, &state.groups);
        if shape.groups != 0 || groups.owner(*oi as u32).ok_or("ordered owner is unreadable")?.is_some() {
            shapes.push(shape);
        }
        let mut targets = vec![None; object.sections.len()];
        for (si, header) in object.sections.iter().enumerate() {
            let name = object.section_name_at(si);
            let Some(id) = tracked_group(name, &state.groups) else {
                continue;
            };
            if keep[si] != Some(true) {
                continue;
            }
            let len = if header.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA != 0 {
                header.size_of_raw_data.max(header.virtual_size)
            } else {
                header.size_of_raw_data
            };
            targets[si] = Some((id, rows[id].len()));
            rows[id].push(Row {
                owner: *oi as u32,
                ordinal: si as u32,
                output: 0,
                alignment: align_of_characteristics(header.characteristics) as u32,
                offset: 0,
                len: u64::from(len),
                key: keys[si].clone(),
                name: name.to_vec(),
                definitions: Vec::new(),
            });
        }
        for symbol in &object.symbols {
            if symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                && symbol.section_number > 0
                && let Some((id, at)) = targets[symbol.section_number as usize - 1]
            {
                rows[id][at]
                    .definitions
                    .push((bald_pe_incr_ordered_state::symbol_key(object.symbol_name(symbol)), symbol.value));
            }
        }
    }
    for row in rows.iter_mut().flatten() {
        row.definitions.sort_unstable_by_key(|d| d.0);
        row.definitions.dedup_by_key(|d| d.0);
    }
    let mut extents = groups.extents;
    let mut named_extents = groups.named_extents.clone();
    let mut updated = None;
    for id in 0..2 {
        if active & (1 << id) == 0 {
            continue;
        }
        let mut tables: std::collections::BTreeMap<Vec<u8>, (Vec<Row>, Vec<&Row>)> = Default::default();
        for row in std::mem::take(&mut rows[id]) {
            tables.entry(namespace(&row.name).to_vec()).or_default().0.push(row);
        }
        for row in groups.previous.iter().filter(|r| group(&r.name) == Some(id)) {
            tables.entry(namespace(&row.name).to_vec()).or_default().1.push(row);
        }
        for (table, (mut table_rows, old)) in tables {
            let mut extent = if id == TLS {
                extents[0]
            } else if table == b".CRT" {
                extents[1]
            } else {
                named_extents.remove(&table)
            };
            let output = match old.first() {
                Some(row) => row.output,
                None => bald_pe_incr_model::output_named(&state.outputs, &state.merges, &table)
                    .ok_or("new ordered group has no output placement")?,
            };
            if old.iter().any(|r| r.output != output) {
                return Err("ordered group spans output sections".into());
            }
            let (barrier, pure) = if id == TLS { bounds::limit(state, output, &old) } else { (u64::MAX, false) };
            if old.iter().any(|r| r.offset.saturating_add(r.len) > barrier) {
                return Err("ordered group has an overlapping foreign contribution".into());
            }
            let out = &mut state.outputs[output as usize];
            let (start, old_end) = match extent {
                Some((saved_output, start, capacity)) if saved_output == output => (start, start + capacity),
                Some(_) => return Err("ordered storage changed output section".into()),
                None => (
                    old.iter().map(|r| r.offset).min().unwrap_or(0),
                    old.iter().map(|r| r.offset + r.len).max().unwrap_or(0),
                ),
            };
            table_rows.sort_by(|a, b| (&a.name, a.owner, a.ordinal).cmp(&(&b.name, b.owner, b.ordinal)));
            let rva = out.rva;
            let place = |rows: &mut [Row], start: u64| -> u64 {
                let mut at = start;
                for row in rows {
                    at = (rva + at).next_multiple_of(u64::from(row.alignment)) - rva;
                    row.output = output;
                    row.offset = at;
                    at += row.len;
                }
                at
            };
            let mut end = place(&mut table_rows, start);
            if id == CALLBACKS {
                let current = updated.as_ref().unwrap_or(headers);
                let number = current
                    .sections
                    .iter()
                    .position(|h| u64::from(h.rva) == out.rva)
                    .ok_or("callback output header is absent")?;
                let initialized = objects.iter().any(|(_, object)| {
                    object.sections.iter().enumerate().any(|(si, h)| {
                        namespace(object.section_name_at(si)) == table.as_slice()
                            && h.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                            && h.size_of_raw_data != 0
                    })
                });
                if let Some(backed) = backing::ensure(out, current, number, end, initialized, image)? {
                    updated = Some(backed);
                }
            }
            if id == TLS {
                if end > barrier {
                    return Err(Decline::new(Kind::Capacity, "ordered TLS exceeds its contiguous owned extent"));
                }
                let (number, _) = headers
                    .sections
                    .iter()
                    .enumerate()
                    .find(|(_, h)| u64::from(h.rva) == out.rva)
                    .ok_or("TLS output header is absent")?;
                let initialized = objects.iter().any(|(_, o)| {
                    o.sections.iter().enumerate().any(|(si, h)| {
                        group(o.section_name_at(si)) == Some(TLS)
                            && h.characteristics & IMAGE_SCN_CNT_UNINITIALIZED_DATA == 0
                            && h.size_of_raw_data != 0
                    })
                });
                if let Some(backed) = backing::ensure(out, headers, number, end, initialized, image)? {
                    updated = Some(backed);
                }
                let header = &updated.as_ref().unwrap_or(headers).sections[number];
                let mapped = u64::from(header.virtual_size.max(header.raw_size).max(1))
                    .next_multiple_of(u64::from(headers.section_alignment.max(1)));
                let next = headers
                    .sections
                    .iter()
                    .filter(|h| h.rva > header.rva)
                    .map(|h| u64::from(h.rva - header.rva))
                    .min()
                    .unwrap_or(u64::MAX);
                let capacity =
                    if initialized { u64::from(header.raw_size).min(mapped).min(next) } else { mapped.min(next) };
                if end > capacity || out.file_off != u64::from(header.raw_offset) {
                    return Err(Decline::new(Kind::Capacity, "ordered TLS exceeds its mapped output capacity"));
                }
                let virtual_size = if pure && out.reserve.1 == 0 { end } else { out.size.max(end) };
                if virtual_size != out.size {
                    out.size = virtual_size;
                    image.write(header.at + 8, &(virtual_size as u32).to_le_bytes())?;
                    let next = updated.get_or_insert_with(|| headers.clone());
                    next.sections[number].virtual_size = virtual_size as u32;
                }
            } else if end > old_end {
                let current_headers = updated.as_ref().unwrap_or(headers);
                if out.reserve.1 != 0 {
                    let at = out.cursor;
                    end = place(&mut table_rows, at);
                    let capacity = (end - at).saturating_add((end - at).max(32)).min(out.reserve.1.saturating_sub(at));
                    if end > out.reserve.1 {
                        // Worded so the next full link grows this reserve.
                        return Err(Decline::new(
                            Kind::Capacity,
                            format!(
                                "the reserve of {} is full (ordered callbacks need {:#x} bytes)",
                                String::from_utf8_lossy(&out.name),
                                end - at
                            ),
                        ));
                    }
                    out.cursor = at + capacity;
                    extent = Some((output, at, capacity));
                } else {
                    let (number, header) = current_headers
                        .sections
                        .iter()
                        .enumerate()
                        .find(|(_, h)| u64::from(h.rva) == out.rva)
                        .ok_or("callback output header is absent")?;
                    let at = out.size;
                    end = place(&mut table_rows, at);
                    let mapped = u64::from(header.virtual_size)
                        .next_multiple_of(u64::from(current_headers.section_alignment.max(1)));
                    let next = current_headers
                        .sections
                        .iter()
                        .filter(|h| h.rva > header.rva)
                        .map(|h| u64::from(h.rva - header.rva))
                        .min()
                        .unwrap_or(u64::MAX);
                    let capacity = u64::from(header.raw_size).min(mapped).min(next);
                    if end > capacity || out.file_off != u64::from(header.raw_offset) {
                        return Err(Decline::new(
                            Kind::Capacity,
                            "ordered callbacks exceed their mapped output capacity",
                        ));
                    }
                    extent = Some((output, at, capacity - at));
                    out.size = end;
                    image.write(header.at + 8, &(end as u32).to_le_bytes())?;
                    let next = updated.get_or_insert_with(|| headers.clone());
                    next.sections[number].virtual_size = end as u32;
                }
            } else if id != TLS && old_end > start {
                extent = Some((output, start, old_end - start));
            }
            if id != TLS && end > out.size {
                let (number, header) = headers
                    .sections
                    .iter()
                    .enumerate()
                    .find(|(_, h)| u64::from(h.rva) == out.rva)
                    .ok_or("ordered header is missing")?;
                out.size = end;
                image.write(header.at + 8, &(end as u32).to_le_bytes())?;
                let next = updated.get_or_insert_with(|| headers.clone());
                next.sections[number].virtual_size = end as u32;
            }
            if id == TLS {
                extents[0] = extent;
            } else if table == b".CRT" {
                extents[1] = extent;
            } else if let Some(extent) = extent {
                named_extents.insert(table, extent);
            }
            rows[id].extend(table_rows);
        }
    }
    let groups = state.ordered.as_mut().unwrap();
    // Only owners whose source geometry changed need a metadata overlay.
    for shape in shapes {
        let old = groups.owner(shape.id).ok_or("ordered owner proof is unreadable")?;
        if old != Some(shape) {
            groups.note(shape).ok_or("ordered owner proof is unreadable")?;
            if groups.updates.contains_key(&shape.id) {
                let owner_rows =
                    std::array::from_fn(|id| rows[id].iter().filter(|r| r.owner == shape.id).cloned().collect());
                groups.changed_rows.insert(shape.id, owner_rows);
            }
        }
    }
    groups.extents = extents;
    groups.named_extents = named_extents;
    groups.projected =
        rows.into_iter().enumerate().filter(|(id, _)| active & (1 << id) != 0).flat_map(|(_, rows)| rows).collect();
    Ok(updated)
}

/// Reflow owns each old and new group interval, including its alignment holes.
/// Clear these before any contributor is emitted so padding retains no old data.
pub fn clear(
    state: &State,
    headers: &bald_pe_incr_tables::headers::Headers,
    image: &mut bald_pe_incr_image::image::Image<'_>,
) -> Result<(), String> {
    let Some(groups) = &state.ordered else {
        return Ok(());
    };
    for id in 0..2 {
        if groups.active & (1 << id) == 0 {
            continue;
        }
        for rows in [&groups.previous, &groups.projected] {
            let mut tables: std::collections::BTreeMap<(u32, Vec<u8>), Vec<&Row>> = Default::default();
            for row in rows.iter().filter(|r| group(&r.name) == Some(id)) {
                tables.entry((row.output, namespace(&row.name).to_vec())).or_default().push(row);
            }
            for selected in tables.into_values() {
                let Some(first) = selected.first() else {
                    continue;
                };
                let out = &state.outputs[first.output as usize];
                let header = headers
                    .sections
                    .iter()
                    .find(|h| u64::from(h.rva) == out.rva)
                    .ok_or("ordered output header is missing")?;
                let start = selected.iter().map(|r| r.offset).min().unwrap();
                let end = selected.iter().map(|r| r.offset + r.len).max().unwrap().min(u64::from(header.raw_size));
                if header.raw_offset != 0 && start < end {
                    image.fill((out.file_off + start) as usize, (end - start) as usize, 0)?;
                }
            }
        }
    }
    Ok(())
}
