//! Edits a re-placing patch makes to an image's sections, in the room
//! after them (`bald_wasm_room`).
use crate::Image;
use bald_wasm_room::uleb;

/// Bytes to write: (file offset, bytes).
pub type Writes = Vec<(u64, Vec<u8>)>;

pub(crate) fn leb(out: &mut Vec<u8>, mut value: u64) {
    loop {
        let byte = (value & 0x7f) as u8;
        value >>= 7;
        if value == 0 {
            out.push(byte);
            return;
        }
        out.push(byte | 0x80);
    }
}

/// Rewrite the sections before CODE, in the room after them, with the
/// patch's new types, functions' types and table entries appended.
pub fn prefix(
    image: &Image<'_>,
    bytes: &[u8],
    (types, functions, table): (&[Vec<u8>], &[u32], &[u32]),
    writes: &mut Writes,
) -> Result<(), String> {
    if types.is_empty() && functions.is_empty() && table.is_empty() {
        return Ok(());
    }
    let code = image.sections.iter().position(|s| s.id == 10).ok_or("no CODE")?;
    if code == 0 || !image.is_room(code - 1) {
        return Err("the sections before CODE have no room".into());
    }
    let room = image.sections[code - 1];
    let start = image.sections[0].start;
    let mut out = Vec::new();
    let section = |out: &mut Vec<u8>, id: u8, payload: &[u8]| {
        out.push(id);
        leb(out, payload.len() as u64);
        out.extend_from_slice(payload);
    };
    // Sections the module lacks, made where they go: a table and its one
    // element segment, for the first function taken by address.
    let fresh_table = !table.is_empty() && image.limits.is_none();
    let fresh_elements = !table.is_empty() && image.elements.is_none();
    let order = |id: u8| [1u8, 2, 3, 4, 5, 13, 6, 7, 8, 9, 12].iter().position(|&o| o == id).unwrap_or(usize::MAX);
    let mut made: Vec<(u8, Vec<u8>)> = Vec::new();
    if fresh_table {
        let size = 1 + table.len() as u64;
        let mut limits = vec![1, 0x70, 1];
        leb(&mut limits, size);
        leb(&mut limits, size);
        made.push((4, limits));
    }
    if fresh_elements {
        let mut elements = vec![1, 0, 0x41, 1, 0x0b];
        leb(&mut elements, table.len() as u64);
        table.iter().for_each(|&f| leb(&mut elements, u64::from(f)));
        made.push((9, elements));
    }
    for s in &image.sections[..code - 1] {
        while let Some(at) = made.iter().position(|(id, _)| order(*id) < order(s.id)) {
            let (id, payload) = made.remove(at);
            section(&mut out, id, &payload);
        }
        let mut at = s.payload;
        let mut payload = Vec::new();
        match s.id {
            1 if !types.is_empty() => {
                let count = uleb(bytes, &mut at).ok_or("types are unreadable")?;
                leb(&mut payload, count + types.len() as u64);
                payload.extend_from_slice(&bytes[at..s.end]);
                types.iter().for_each(|t| payload.extend_from_slice(t));
            }
            3 if !functions.is_empty() => {
                leb(&mut payload, (image.function_types.len() + functions.len()) as u64);
                for &ty in image.function_types.iter().chain(functions) {
                    leb(&mut payload, u64::from(ty));
                }
            }
            4 if !table.is_empty() && !fresh_table => {
                let (flags, min, max) = image.limits.ok_or("the table cannot grow")?;
                // Its entries end where the element segment's do, past index 0.
                let used = image.elements.map_or(1, |(base, count)| base + count).max(min);
                let grown = used + table.len() as u32;
                let max = match max {
                    Some(max) if max == min || max >= grown => Some(max.max(grown)),
                    Some(_) => return Err("the table's maximum leaves no room".into()),
                    None => None,
                };
                payload.extend([1, 0x70, flags]);
                leb(&mut payload, u64::from(grown));
                max.into_iter().for_each(|m| leb(&mut payload, u64::from(m)));
            }
            9 if !table.is_empty() && !fresh_elements => {
                let (_, count) = image.elements.ok_or("the table has no one element segment to grow")?;
                // One segment: flags 0, an i32.const offset, then its functions.
                uleb(bytes, &mut at).ok_or("elements are unreadable")?;
                let expr = at;
                // Its flags, then `i32.const` (0x41), the offset, `end`.
                uleb(bytes, &mut at).ok_or("elements are unreadable")?;
                if bytes.get(at) != Some(&0x41) {
                    return Err("the element segment's offset is not a constant".into());
                }
                at += 1;
                uleb(bytes, &mut at).ok_or("elements are unreadable")?;
                if bytes.get(at) != Some(&0x0b) {
                    return Err("the element segment's offset is not a constant".into());
                }
                at += 1;
                payload.push(1);
                payload.extend_from_slice(&bytes[expr..at]);
                uleb(bytes, &mut at).ok_or("elements are unreadable")?;
                leb(&mut payload, u64::from(count) + table.len() as u64);
                payload.extend_from_slice(&bytes[at..s.end]);
                table.iter().for_each(|&f| leb(&mut payload, u64::from(f)));
            }
            _ => {
                out.extend_from_slice(&bytes[s.start..s.end]);
                continue;
            }
        }
        section(&mut out, s.id, &payload);
    }
    for (id, payload) in made {
        section(&mut out, id, &payload);
    }
    let left =
        (room.end - start).checked_sub(out.len() + bald_wasm_room::FRAMING).ok_or("the room before CODE is used up")?;
    out.push(0);
    out.extend(bald_wasm_room::padded((1 + bald_wasm_room::NAME.len() + left) as u32));
    out.push(bald_wasm_room::NAME.len() as u8);
    out.extend(bald_wasm_room::NAME.as_bytes());
    out.resize(room.end - start, 0);
    writes.push((start as u64, out));
    Ok(())
}

/// Append data `segments` (address, bytes) to DATA, in the room after it.
pub fn append_data(
    image: &Image<'_>,
    bytes: &[u8],
    segments: &[(u64, Vec<u8>)],
    writes: &mut Writes,
) -> Result<(), String> {
    if segments.is_empty() {
        return Ok(());
    }
    let index = image.sections.iter().position(|s| s.id == 11).ok_or("no DATA")?;
    let data = image.sections[index];
    if !image.is_room(index + 1) || data.payload - data.start != 6 || image.section(12).is_some() {
        return Err("DATA has no room after it".into());
    }
    if image.section(5).is_none() {
        return Err("new data needs a memory the module defines".into());
    }
    let room = image.sections[index + 1];
    let mut at = data.payload;
    let count = uleb(bytes, &mut at).ok_or("DATA is unreadable")?;
    if at - data.payload != 5 {
        return Err("DATA's count is not padded".into());
    }
    let mut tail = Vec::new();
    for (address, contents) in segments {
        tail.extend([0, 0x41]);
        let mut value = *address as i64;
        loop {
            let byte = (value & 0x7f) as u8;
            value >>= 7;
            let done = (value == 0 && byte & 0x40 == 0) || (value == -1 && byte & 0x40 != 0);
            tail.push(if done { byte } else { byte | 0x80 });
            if done {
                break;
            }
        }
        tail.push(0x0b);
        leb(&mut tail, contents.len() as u64);
        tail.extend(contents);
    }
    let left =
        (room.end - room.start).checked_sub(tail.len() + bald_wasm_room::FRAMING).ok_or("DATA's room is used up")?;
    writes.push((data.payload as u64, bald_wasm_room::padded((count + segments.len() as u64) as u32).to_vec()));
    writes
        .push((data.start as u64 + 1, bald_wasm_room::padded((data.end - data.payload + tail.len()) as u32).to_vec()));
    tail.push(0);
    tail.extend(bald_wasm_room::padded((1 + bald_wasm_room::NAME.len() + left) as u32));
    tail.push(bald_wasm_room::NAME.len() as u8);
    tail.extend(bald_wasm_room::NAME.as_bytes());
    writes.push((data.end as u64, tail));
    Ok(())
}

/// Give the `contents.len()` bytes at memory `address` new initial bytes:
/// where an active segment holds them, in place; elsewhere, unless they are
/// zeros no segment covers, by a segment in `appended`, which instantiation
/// applies over the earlier ones.
pub fn rewrite_data(
    image: &Image<'_>,
    bytes: &[u8],
    address: u64,
    contents: Vec<u8>,
    writes: &mut Writes,
    appended: &mut Vec<(u64, Vec<u8>)>,
) {
    match image.data_at(address, contents.len()) {
        Some(at) if bytes[at..at + contents.len()] == contents[..] => {}
        Some(at) => writes.push((at as u64, contents)),
        None if contents.iter().all(|&b| b == 0) && !image.initializes(address, contents.len()) => {}
        None => appended.push((address, contents)),
    }
}
