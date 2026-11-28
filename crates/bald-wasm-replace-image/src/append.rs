//! Appending to an image in the room after its sections: new function
//! bodies with their names, and new custom sections at its end.
use crate::Image;
use crate::edit::{Writes, leb};
use bald_wasm_room::uleb;

/// A slot's body: `bytes` with `nop`s before its closing `end` to `span`.
pub fn padded(bytes: &[u8], span: usize) -> Option<Vec<u8>> {
    let (head, end) = bytes.split_at(bytes.len().checked_sub(1)?);
    (end == [0x0b] && bytes.len() <= span).then(|| {
        let mut body = vec![0x01; span];
        body[..head.len()].copy_from_slice(head);
        body[span - 1] = 0x0b;
        body
    })
}

/// A slot's body that calls function `target`, of type `ty`, with its
/// arguments: what an outgrown slot holds.
pub fn thunk(image: &Image<'_>, ty: u32, target: u32, span: usize) -> Option<Vec<u8>> {
    let params = image.params.get(ty as usize).copied().flatten()?;
    let mut body = vec![0];
    for i in 0..params {
        body.push(0x20);
        leb(&mut body, u64::from(i));
    }
    body.push(0x10);
    body.extend(bald_wasm_room::padded(target));
    body.push(0x0b);
    padded(&body, span)
}

fn leb_len(value: u64) -> usize {
    let mut out = Vec::new();
    leb(&mut out, value);
    out.len()
}

/// Append `bodies` to CODE and the function and name sections, in the
/// room after them; returns the output's new size, and where the rewritten
/// name section ends in the image as it was, past which every byte moves
/// by the difference of the sizes.
pub fn code(
    image: &Image<'_>,
    bytes: &[u8],
    bodies: &[(u32, Vec<u8>, u32)],
    named: &[(u64, &str)],
    writes: &mut Writes,
    placed_at: &mut hashbrown::HashMap<u32, usize>,
) -> Result<(u64, Option<usize>), String> {
    if bodies.is_empty() {
        return Ok((bytes.len() as u64, None));
    }
    let code_index = image.sections.iter().position(|s| s.id == 10).ok_or("no CODE")?;
    let code = image.sections[code_index];
    if !image.is_room(code_index + 1) || code.payload - code.start != 6 {
        return Err("CODE has no room after it".into());
    }
    let room = image.sections[code_index + 1];
    let count = image.bodies.len() as u64 + bodies.len() as u64;
    let mut at = code.payload;
    let old_count = uleb(bytes, &mut at).ok_or("CODE is unreadable")?;
    if leb_len(count) != leb_len(old_count) {
        return Err("CODE's function count would need another byte".into());
    }
    let mut tail = Vec::new();
    for (ordinal, body, _) in bodies {
        let slot = bald_wasm_incr_fingerprint::slot(body.len() as u64) as usize;
        let body = padded(body, slot).ok_or("a function does not end")?;
        leb(&mut tail, body.len() as u64);
        placed_at.insert(*ordinal, code.end + tail.len());
        tail.extend(body);
    }
    let left =
        (room.end - room.start).checked_sub(tail.len() + bald_wasm_room::FRAMING).ok_or("CODE's room is used up")?;
    let mut count_bytes = Vec::new();
    leb(&mut count_bytes, count);
    writes.push((code.payload as u64, count_bytes));
    let code_len = (code.end - code.payload + tail.len()) as u32;
    writes.push((code.start as u64 + 1, bald_wasm_room::padded(code_len).to_vec()));
    let mut room_bytes = tail;
    room_bytes.push(0);
    room_bytes.extend(bald_wasm_room::padded((1 + bald_wasm_room::NAME.len() + left) as u32));
    room_bytes.push(bald_wasm_room::NAME.len() as u8);
    room_bytes.extend(bald_wasm_room::NAME.as_bytes());
    writes.push((code.end as u64, room_bytes));
    // Their names, at the end of the function names, and what follows.
    let names = (image.sections.iter().copied())
        .find(|&s| s.id == 0 && bald_wasm_room::custom_name(bytes, s).is_some_and(|(n, _)| n == b"name"))
        .ok_or("no name section")?;
    let (_, contents) = bald_wasm_room::custom_name(bytes, names).ok_or("no name section")?;
    let mut rebuilt = Vec::new();
    let mut at = contents;
    while at < names.end {
        let id = bytes[at];
        at += 1;
        let len = uleb(bytes, &mut at).ok_or("names are unreadable")? as usize;
        let end = at + len;
        if id == 1 {
            let mut p = at;
            let n = uleb(bytes, &mut p).ok_or("names are unreadable")?;
            let mut sub = Vec::new();
            leb(&mut sub, n + named.len() as u64);
            sub.extend_from_slice(&bytes[p..end]);
            for &(index, name) in named {
                leb(&mut sub, index);
                leb(&mut sub, name.len() as u64);
                sub.extend(name.as_bytes());
            }
            rebuilt.push(1);
            leb(&mut rebuilt, sub.len() as u64);
            rebuilt.extend(sub);
        } else {
            rebuilt.extend_from_slice(&bytes[at - 1 - leb_len(len as u64)..end]);
        }
        at = end;
    }
    let mut section = Vec::new();
    leb(&mut section, 4);
    section.extend(b"name");
    section.extend(rebuilt);
    let mut tail = vec![0];
    leb(&mut tail, section.len() as u64);
    tail.extend(section);
    tail.extend_from_slice(&bytes[names.end..]);
    let size = names.start + tail.len();
    writes.push((names.start as u64, tail));
    Ok((size as u64, Some(names.end)))
}

/// Append new custom sections `made` (name, contents) at `size`, the
/// output's end, each with room after it; returns the new size.
pub fn sections(mut size: u64, made: Vec<(String, Vec<u8>)>, writes: &mut Writes) -> Result<u64, String> {
    for (name, contents) in made {
        let mut section = vec![0];
        let payload = 1 + name.len() + contents.len();
        section.extend(bald_wasm_room::padded(u32::try_from(payload).map_err(|_| "a debug section is too large")?));
        leb(&mut section, name.len() as u64);
        section.extend(name.as_bytes());
        section.extend(contents.iter());
        let room = contents.len() / 2 + (64 << 10);
        section.push(0);
        section.extend(bald_wasm_room::padded((1 + bald_wasm_room::NAME.len() + room) as u32));
        section.push(bald_wasm_room::NAME.len() as u8);
        section.extend(bald_wasm_room::NAME.as_bytes());
        section.resize(section.len() + room, 0);
        writes.push((size, section.clone()));
        size += section.len() as u64;
    }
    Ok(size)
}

/// Function `index`'s table slot: the one it has, or a new one after the
/// element segment's, recorded in `added`.
pub fn table_slot(image: &Image<'_>, added: &mut Vec<u32>, index: u32) -> Result<u32, String> {
    if let Some(&slot) = image.table.get(&index) {
        return Ok(slot);
    }
    // A module with no table gets one, its index 0 null as wasm-ld leaves it.
    let (base, count) = match (image.elements, image.limits) {
        (Some(elements), _) => elements,
        (None, None) => (1, 0),
        (None, Some((_, min, _))) if min <= 1 => (1, 0),
        (None, Some(_)) => return Err("the table has no one element segment to grow".into()),
    };
    let at = match added.iter().position(|&f| f == index) {
        Some(at) => at,
        None => {
            added.push(index);
            added.len() - 1
        }
    };
    Ok(base + count + at as u32)
}
