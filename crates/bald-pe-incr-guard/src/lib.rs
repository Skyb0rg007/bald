//! Maintain canonical linker tables before source relocation. Configurations
//! and other consumers then use the same current globals as a fresh link.
pub mod metadata;
mod sources;
use bald_coff::CoffObject;
use bald_pe_incr_image::image::Image;
use bald_pe_incr_model::Resolved;
use bald_pe_incr_place::place::Layout;
use bald_pe_incr_state::state::{State, name_key};
use bald_pe_incr_synthetic::{
    COUNT_NAMES, FLAGS_NAME, FLAGS_OWNED, Guard, TABLE_NAMES, Table, mangle,
};
use bald_pe_incr_tables::headers::Headers;
use bald_relink_reason::{Decline, Kind};

pub fn enabled(state: &State) -> bool {
    state
        .guard
        .as_ref()
        .is_some_and(|guard| guard.active & 1 != 0)
}

fn location(state: &State, rva: u64, len: u64) -> Option<usize> {
    state.outputs.iter().find_map(|out| {
        let off = rva.checked_sub(out.rva)?;
        (off.checked_add(len)? <= out.size)
            .then(|| usize::try_from(out.file_off.checked_add(off)?).ok())
            .flatten()
    })
}
fn read(state: &State, image: &Image<'_>, table: Table) -> Result<Vec<u32>, String> {
    if table.count == 0 {
        return Ok(Vec::new());
    }
    let len = u64::from(table.count) * 4;
    let at = location(state, u64::from(table.rva), len)
        .ok_or("a canonical guard table is outside its output")?;
    let bytes = image
        .read(at, len as usize)
        .ok_or("a canonical guard table is outside the image")?;
    let values: Vec<u32> = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|b| u32::from_le_bytes(*b))
        .collect();
    if values.windows(2).any(|w| w[0] >= w[1]) {
        return Err("canonical guard targets are not unique and ordered".into());
    }
    Ok(values)
}
fn allocate(state: &mut State, count: usize) -> Result<Table, Decline> {
    let len = (count as u64)
        .checked_mul(4)
        .ok_or("guard table size overflows")?;
    let out = state
        .outputs
        .iter_mut()
        .find(|o| o.name == b".rdata" && o.reserve.1 != 0)
        .ok_or_else(|| Decline::new(Kind::Capacity, "guard tables have no .rdata reserve"))?;
    let at = out
        .cursor
        .checked_add(3)
        .map(|n| n & !3)
        .ok_or("guard reserve offset overflows")?;
    let available = out.reserve.1.saturating_sub(at) & !3;
    if len > available {
        // Worded as `place` words it, so the next full link grows the
        // reserve (`bald_pe_incr_files::grow_reserve`).
        return Err(Decline::new(
            Kind::Capacity,
            format!(
                "the reserve of {} is full (a guard table needs {len:#x} bytes)",
                String::from_utf8_lossy(&out.name)
            ),
        ));
    }
    let capacity = bald_input_types::incremental_slot_of(len).min(available) & !3;
    out.cursor = at + capacity;
    Ok(Table {
        rva: u32::try_from(out.rva.checked_add(at).ok_or("guard table RVA overflows")?)
            .map_err(|_| "guard table RVA exceeds u32")?,
        count: u32::try_from(count).map_err(|_| "guard table count exceeds u32")?,
        capacity: u32::try_from(capacity / 4).map_err(|_| "guard capacity exceeds u32")?,
    })
}
fn change(state: &mut State, name: &[u8], value: Resolved, changed: &mut Vec<u128>) {
    let key = name_key(name);
    if state.resolve_key(key) != Some(value) {
        state.add(key, value);
        changed.push(key);
    }
}
fn initial(state: &State) -> Guard<'static> {
    let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let mut guard = Guard::default();
    for i in 0..5 {
        if state.resolve(mangle(TABLE_NAMES[i], pe32)) == Some(Resolved::Absolute(0)) {
            guard.owned |= 1 << i;
        }
        if state.resolve(mangle(COUNT_NAMES[i], pe32)) == Some(Resolved::Absolute(0)) {
            guard.owned |= 1 << (i + 5);
        }
    }
    if matches!(
        state.resolve(mangle(FLAGS_NAME, pe32)),
        Some(Resolved::Absolute(_))
    ) {
        guard.owned |= FLAGS_OWNED;
    }
    guard
}

/// Return bindings whose actual consumers must be present before emitting.
pub fn prepare(
    state: &mut State,
    objects: &[(usize, CoffObject<'_>)],
    layouts: &[Layout],
    headers: &Headers,
    image: &mut Image<'_>,
) -> Result<Vec<u128>, Decline> {
    if state.guard.is_none() && layouts.iter().all(|l| l.features & 0x800 == 0) {
        return Ok(Vec::new());
    }
    let pe32 = state.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386;
    let mut guard = state
        .guard
        .take()
        .unwrap_or_else(|| Box::new(initial(state)));
    for (i, origin) in guard.origins.iter_mut().enumerate() {
        if let Some((owner, _, _)) = *origin
            && let Some((at, (_, object))) = objects
                .iter()
                .enumerate()
                .find(|(_, (oi, _))| *oi == owner as usize)
        {
            *origin = object
                .symbols
                .iter()
                .enumerate()
                .find_map(|(index, symbol)| {
                    (symbol.section_number > 0
                        && object.symbol_name(symbol) == mangle(TABLE_NAMES[i], pe32))
                    .then(|| {
                        let out = layouts[at].outs[symbol.section_number as usize - 1]?;
                        let rva = u32::try_from(layouts[at].public[index]).ok()?;
                        Some((owner, rva, out))
                    })
                    .flatten()
                });
        }
    }
    guard
        .cf_owners
        .retain(|&oi| !state.in_patch.contains(&(oi as usize)));
    for ((oi, object), layout) in objects.iter().zip(layouts) {
        if layout.features & 0x800 != 0 {
            guard.cf_owners.push(*oi as u32);
        }
        if guard.active & 16 != 0
            && layout.features & 1 == 0
            && state.objects[*oi].name != "<removed>"
        {
            return Err("changed input is not compatible with /SAFESEH".into());
        }
        if guard.active & 1 != 0 {
            metadata::keep_types(state, object, layout, &guard)?;
        }
    }
    guard.cf_owners.sort_unstable();
    guard.cf_owners.dedup();
    guard.flags = if guard.active & 1 != 0 {
        0x500
            | if guard.active & 4 != 0 { 0x10000 } else { 0 }
            | if guard.active & 8 != 0 { 0x400000 } else { 0 }
    } else if guard.cf_owners.is_empty() {
        0
    } else {
        0x100
    };
    if guard.active & 31 == 0 {
        let mut changed = Vec::new();
        if guard.owned & FLAGS_OWNED != 0 {
            change(
                state,
                mangle(FLAGS_NAME, pe32),
                Resolved::Absolute(u64::from(guard.flags)),
                &mut changed,
            );
        }
        state.guard = (!guard.cf_owners.is_empty()).then_some(guard);
        return Ok(changed);
    }
    let rows = objects
        .iter()
        .zip(layouts)
        .map(|((_, o), l)| metadata::rows(o, l, guard.active))
        .collect::<Result<Vec<_>, _>>()?;
    guard.pending.retain(|_, users| {
        users.retain(|oi| !state.in_patch.contains(&(*oi as usize)));
        !users.is_empty()
    });
    for (((oi, object), _), rows) in objects.iter().zip(layouts).zip(&rows) {
        for &index in rows.iter().flatten() {
            let symbol = &object.symbols[index];
            let name = object.symbol_name(symbol);
            if symbol.section_number == 0
                && matches!(state.resolve(name), None | Some(Resolved::Gone))
            {
                guard
                    .pending
                    .entry(name_key(name))
                    .or_default()
                    .push(*oi as u32);
            }
        }
    }
    for users in guard.pending.values_mut() {
        users.sort_unstable();
        users.dedup();
    }
    let mut changed = Vec::new();
    for i in 0..5 {
        let delta = sources::update_kind(&mut guard, state, objects, layouts, &rows, i)?;
        let values = if delta.added.is_empty() && delta.removed.is_empty() {
            None
        } else {
            let mut current = read(state, image, guard.tables[i])?;
            current.retain(|rva| !delta.removed.contains(rva));
            current.extend(delta.added.iter().copied());
            current.sort_unstable();
            current.dedup();
            Some(current)
        };
        let old = guard.tables[i];
        let mut table = old;
        if let Some(values) = values.as_ref() {
            if values.len() > old.capacity as usize {
                table = allocate(state, values.len())?;
            }
            table.count =
                u32::try_from(values.len()).map_err(|_| "guard table count exceeds u32")?;
            if !values.is_empty() {
                let at = location(state, u64::from(table.rva), values.len() as u64 * 4)
                    .ok_or("a guard table exceeds its output")?;
                let bytes: Vec<u8> = values.iter().flat_map(|v| v.to_le_bytes()).collect();
                if image.read(at, bytes.len()).as_deref() != Some(bytes.as_slice()) {
                    image.write(at, &bytes)?;
                }
            }
        }
        guard.tables[i] = table;
        if guard.owned & (1 << i) != 0 || guard.active & (1 << i) != 0 {
            let binding = if table.count == 0 {
                guard.origins[i].map_or(Resolved::Absolute(0), |(_, rva, out)| Resolved::Defined {
                    rva: u64::from(rva),
                    out,
                })
            } else {
                let out = state
                    .outputs
                    .iter()
                    .position(|o| {
                        u64::from(table.rva) >= o.rva && u64::from(table.rva) - o.rva < o.size
                    })
                    .ok_or("guard binding has no output section")?;
                Resolved::Defined {
                    rva: u64::from(table.rva),
                    out: out as u32,
                }
            };
            if table.count != 0 || guard.origins[i].is_none() {
                guard.owned |= 1 << i;
            } else {
                guard.owned &= !(1 << i);
            }
            change(state, mangle(TABLE_NAMES[i], pe32), binding, &mut changed);
        }
        if guard.owned & (1 << (i + 5)) != 0 {
            change(
                state,
                mangle(COUNT_NAMES[i], pe32),
                Resolved::Absolute(u64::from(table.count)),
                &mut changed,
            );
        }
    }
    if guard.owned & FLAGS_OWNED != 0 {
        change(
            state,
            mangle(FLAGS_NAME, pe32),
            Resolved::Absolute(u64::from(guard.flags)),
            &mut changed,
        );
    }
    if guard.active & 16 != 0 {
        let config = [b"_load_config_used".as_slice(), b"__load_config_used"]
            .iter()
            .any(|name| matches!(state.resolve(name), Some(Resolved::Defined { .. })));
        let no_seh = guard.active & 32 != 0 || guard.tables[4].count == 0 || !config;
        let at = headers.optional + 70;
        let old = u16::from_le_bytes(
            image
                .read(at, 2)
                .ok_or("truncated PE characteristics")?
                .as_ref()
                .try_into()
                .unwrap(),
        );
        let flags = (old & !0x400) | if no_seh { 0x400 } else { 0 };
        if flags != old {
            image.write(at, &flags.to_le_bytes())?;
        }
    }
    state.guard = Some(guard);
    Ok(changed)
}
