//! Retire proven data IAT cells while preserving every surviving slot address.
use bald_pe_incr_image::image::Image;
use bald_pe_incr_state::state::State;
use bald_pe_incr_tables::headers::Headers;
use std::collections::{BTreeMap, BTreeSet};

fn word(bytes: &[u8], at: usize) -> Result<u32, String> {
    Ok(u32::from_le_bytes(
        bytes
            .get(at..at + 4)
            .ok_or("truncated import descriptor")?
            .try_into()
            .unwrap(),
    ))
}
fn read(image: &Image<'_>, headers: &Headers, rva: u64, size: usize) -> Result<Vec<u8>, String> {
    let at = headers
        .file_offset(rva)
        .ok_or("an import field is outside raw sections")?;
    Ok(image
        .read(
            usize::try_from(at).map_err(|_| "import file offset exceeds usize")?,
            size,
        )
        .ok_or("an import field cannot be read")?
        .to_vec())
}
fn string(image: &Image<'_>, headers: &Headers, rva: u64) -> Result<Vec<u8>, String> {
    let section = headers
        .sections
        .iter()
        .find(|s| rva >= u64::from(s.rva) && rva < u64::from(s.rva) + u64::from(s.raw_size))
        .ok_or("import name is outside raw sections")?;
    let size = usize::try_from(u64::from(section.rva) + u64::from(section.raw_size) - rva)
        .map_err(|_| "import name extent exceeds usize")?
        .min(65536);
    let bytes = read(image, headers, rva, size)?;
    let end = bytes
        .iter()
        .position(|&b| b == 0)
        .ok_or("unterminated import name")?;
    Ok(bytes[..end].to_vec())
}
/// Headers can already have changed in this transaction; never read the base
/// mapping to recover a directory after retiring or adding descriptors.
pub(crate) fn directory(image: &Image<'_>, headers: &Headers) -> Result<(u32, u32), String> {
    let bytes = image
        .read(headers.directory_at(1), 8)
        .ok_or("unreadable import data directory")?;
    Ok((word(&bytes, 0)?, word(&bytes, 4)?))
}

// Keep absent-feature checks in the caller: entering the full repair routine
// needlessly faults in its code and stack on ordinary warm links.
#[inline(always)]
pub fn imports(
    state: &mut State<'_>,
    headers: &Headers,
    image: &mut Image<'_>,
    slots: &[(u128, u64)],
) -> Result<(), String> {
    if slots.is_empty() {
        return Ok(());
    }
    imports_present(state, headers, image, slots)
}

#[inline(never)]
fn imports_present(
    state: &mut State<'_>,
    headers: &Headers,
    image: &mut Image<'_>,
    slots: &[(u128, u64)],
) -> Result<(), String> {
    if slots.is_empty() {
        return Ok(());
    }
    let mut wanted = BTreeMap::new();
    for &(key, rva) in slots {
        let index = state
            .importable
            .names
            .binary_search_by_key(&key, |row| row.0)
            .map_err(|_| "retired IAT has no archive provider proof")?;
        let entry = state.importable.names[index].1;
        if entry & 1 != 0 {
            return Err("an import thunk was mistaken for a data IAT cell".into());
        }
        let spec = state
            .importable
            .specs
            .get((entry >> 1) as usize)
            .ok_or("missing retired import specification")?;
        if wanted.insert(rva, spec).is_some_and(|old| old != spec) {
            return Err("conflicting retired IAT specifications".into());
        }
    }
    let width = if headers.pe32 { 4u64 } else { 8 };
    let ordinal_bit = 1u64 << (width * 8 - 1);
    let (rva, size) = directory(image, headers)?;
    if rva == 0 || size < 20 {
        return Err("retired IAT has no loader import directory".into());
    }
    let old = read(image, headers, u64::from(rva), size as usize)?;
    let descriptors = bald_pe_incr_tables::imports::descriptors(&old);
    if descriptors.len() + 20 > old.len() {
        return Err("unterminated import descriptors".into());
    }
    let mut next = Vec::new();
    let mut found = BTreeSet::new();
    let mut clears = Vec::new();
    let mut live = None::<(u64, u64)>;
    for row in descriptors.as_chunks::<20>().0 {
        let lookup = u64::from(word(row, 0)?);
        let address = u64::from(word(row, 16)?);
        if lookup == 0 || address == 0 {
            return Err("an import descriptor has no independent lookup table".into());
        }
        let mut index = 0u64;
        let mut run = None;
        loop {
            let delta = index.checked_mul(width).ok_or("import table overflows")?;
            let bytes = read(
                image,
                headers,
                lookup.checked_add(delta).ok_or("lookup RVA overflows")?,
                width as usize,
            )?;
            let mut value = [0; 8];
            value[..width as usize].copy_from_slice(&bytes);
            let value = u64::from_le_bytes(value);
            let slot = address.checked_add(delta).ok_or("IAT RVA overflows")?;
            let retiring = wanted.get(&slot);
            if value == 0 || retiring.is_some() {
                if let Some(first) = run.take() {
                    let mut part = *row;
                    part[..4].copy_from_slice(
                        &u32::try_from(lookup + first * width)
                            .map_err(|_| "lookup exceeds PE limits")?
                            .to_le_bytes(),
                    );
                    part[16..20].copy_from_slice(
                        &u32::try_from(address + first * width)
                            .map_err(|_| "IAT exceeds PE limits")?
                            .to_le_bytes(),
                    );
                    next.extend_from_slice(&part);
                }
                if value == 0 {
                    break;
                }
            }
            if let Some(spec) = retiring {
                if word(row, 4)? != 0 || word(row, 8)? != 0 {
                    return Err(
                        "a bound or forwarded IAT cannot be retired as a native import".into(),
                    );
                }
                if !string(image, headers, u64::from(word(row, 12)?))?
                    .eq_ignore_ascii_case(spec.dll.as_bytes())
                {
                    return Err("retired IAT DLL disagrees with its archive provider".into());
                }
                let matches = if value & ordinal_bit != 0 {
                    spec.name.is_none() && value & !ordinal_bit == u64::from(spec.hint)
                } else {
                    spec.name.as_ref().is_some_and(|name| {
                        string(image, headers, value + 2)
                            .is_ok_and(|actual| actual == name.as_bytes())
                    })
                };
                if !matches || !found.insert(slot) {
                    return Err("retired IAT entry disagrees with its archive provider".into());
                }
                clears.push((lookup + delta, slot));
            } else {
                run.get_or_insert(index);
                live = Some(live.map_or((slot, slot + 2 * width), |(first, end)| {
                    (first.min(slot), end.max(slot + 2 * width))
                }));
            }
            index = index.checked_add(1).ok_or("import table index overflows")?;
        }
    }
    if found.len() != wanted.len() {
        return Err("a retired IAT cell has no unique loader descriptor".into());
    }
    if let Some(guard) = &mut state.guard {
        for &rva in &found {
            guard
                .retire_slot(
                    u32::try_from(rva).map_err(|_| "retired guard IAT exceeds PE limits")?,
                    width as u32,
                )
                .ok_or("retired IAT has no exact guard slot ownership")?;
        }
    }
    next.resize(next.len() + 20, 0);
    let (out_rva, out_file) = if next.len() <= size as usize {
        (
            u64::from(rva),
            headers
                .file_offset(u64::from(rva))
                .ok_or("missing import directory storage")?,
        )
    } else {
        let output = state
            .outputs
            .iter_mut()
            .find(|o| {
                o.reserve.1 != 0
                    && o.cursor
                        .next_multiple_of(4)
                        .checked_add(next.len() as u64)
                        .is_some_and(|end| end <= o.reserve.1)
            })
            .ok_or("no reserve for split import descriptors")?;
        let at = output.cursor.next_multiple_of(4);
        output.cursor = at + next.len() as u64;
        (output.rva + at, output.file_off + at)
    };
    for (lookup, slot) in clears {
        for rva in [lookup, slot] {
            let at = headers
                .file_offset(rva)
                .ok_or("retired import cell has no file offset")?;
            image.fill(at as usize, width as usize, 0)?;
        }
    }
    image.write(out_file as usize, &next)?;
    let descriptor = if live.is_some() {
        [
            u32::try_from(out_rva).map_err(|_| "import directory exceeds PE limits")?,
            next.len() as u32,
        ]
    } else {
        [0, 0]
    };
    let iat = match live {
        Some((first, end)) => [
            u32::try_from(first).map_err(|_| "IAT exceeds PE limits")?,
            u32::try_from(end - first).map_err(|_| "IAT extent exceeds PE limits")?,
        ],
        None => [0, 0],
    };
    for (index, words) in [(1, descriptor), (12, iat)] {
        for (field, value) in words.into_iter().enumerate() {
            image.write(
                headers.directory_at(index) + field * 4,
                &value.to_le_bytes(),
            )?;
        }
    }
    Ok(())
}
