//! Reframe CODE after canonical body slots change. Function indices and
//! bindings stay fixed; only file offsets move. No input is relinked here.
use bald_wasm_binary::binary::uint;
use bald_wasm_incr_snapshot::{MemberKind, Place, Snapshot};
use std::collections::BTreeMap;
use std::io::{Read as _, Seek as _, SeekFrom};

fn uleb(bytes: &[u8], at: &mut usize) -> Result<usize, String> {
    let mut value = 0u64;
    for shift in (0..35).step_by(7) {
        let byte = *bytes.get(*at).ok_or("truncated Wasm framing")?;
        *at += 1;
        value |= u64::from(byte & 0x7f) << shift;
        if byte & 0x80 == 0 {
            return usize::try_from(value).map_err(|_| "Wasm size overflow".into());
        }
    }
    Err("invalid Wasm framing".into())
}

pub struct Reflow {
    pub size: u64,
    pub map: Option<Vec<u8>>,
}

pub fn finish(
    file: &mut std::fs::File,
    snapshot: &mut Snapshot,
    bodies: BTreeMap<u64, Vec<u8>>,
    writes: &mut super::Writes,
    fields: bald_wasm_incr_reframe::Fields,
    opts: &bald_wasm_options::Options,
    map: Option<&[u8]>,
) -> Result<Reflow, String> {
    let old_size = file.metadata().map_err(|e| e.to_string())?.len();
    let resized = snapshot.files.iter().flat_map(|f| &f.members).any(|m| {
        let MemberKind::Linked(object) = &m.kind else {
            return false;
        };
        object.code.iter().any(|c| match c.chunk.place {
            Place::At(at) => bodies.get(&at).is_some_and(|b| b.len() as u64 != c.span),
            Place::Dead | Place::Fixed => false,
        })
    });
    let moved_fields = fields
        .iter()
        .any(|(&old, &(body, relative))| old != body + relative);
    if !resized && !moved_fields && snapshot.offsets.iter().all(|r| r.delta == r.previous_delta) {
        writes.extend(bodies);
        return Ok(Reflow {
            size: old_size,
            map: None,
        });
    }
    if snapshot.code_offsets {
        return Err("capability: CODE resizing needs refreshed function-offset relocations".into());
    }
    let mut image = Vec::new();
    file.seek(SeekFrom::Start(0))
        .and_then(|_| file.read_to_end(&mut image))
        .map_err(|e| e.to_string())?;
    for (offset, bytes) in writes.iter() {
        let at = usize::try_from(*offset).map_err(|_| "patch offset overflow")?;
        image
            .get_mut(at..at.checked_add(bytes.len()).ok_or("patch offset overflow")?)
            .ok_or("a patch lies outside the output")?
            .copy_from_slice(bytes);
    }
    let mut at = 8;
    let mut code = None;
    while at < image.len() {
        let start = at;
        let id = image[at];
        at += 1;
        let len = uleb(&image, &mut at)?;
        let end = at
            .checked_add(len)
            .filter(|&v| v <= image.len())
            .ok_or("invalid section size")?;
        if id == 0 {
            let mut cursor = at;
            let n = uleb(&image[..end], &mut cursor)?;
            let name = image
                .get(cursor..cursor.checked_add(n).ok_or("custom name overflow")?)
                .filter(|_| cursor + n <= end)
                .ok_or("invalid custom name")?;
            // These sections contain code/file positions. Unknown custom
            // sections are opaque too: their absence of addresses is unproven.
            if !matches!(
                name,
                b"name" | b"producers" | b"target_features" | b"build_id"
            ) && !(opts.emit_relocs || opts.relocatable)
                && snapshot
                    .customs
                    .binary_search(&bald_input_fingerprint::probe_hash(name))
                    .is_err()
            {
                return Err(
                    "capability: CODE resizing needs rewritten custom-section addresses".into(),
                );
            }
        } else if id == 10 && code.replace((start, at, end)).is_some() {
            return Err("duplicate CODE section".into());
        }
        at = end;
    }
    let (_start, payload, end) = code.ok_or("missing CODE section")?;
    let mut cursor = payload;
    let count = uleb(&image[..end], &mut cursor)?;
    let mut framed = Vec::new();
    uint(&mut framed, count as u32);
    let mut places = BTreeMap::new();
    let mut used = 0;
    for _ in 0..count {
        let len = uleb(&image[..end], &mut cursor)?;
        let old = cursor;
        cursor = cursor
            .checked_add(len)
            .filter(|&v| v <= end)
            .ok_or("invalid function size")?;
        let body = if let Some(body) = bodies.get(&(old as u64)) {
            used += 1;
            body.as_slice()
        } else {
            &image[old..cursor]
        };
        uint(
            &mut framed,
            u32::try_from(body.len()).map_err(|_| "body size overflow")?,
        );
        places.insert(
            old as u64,
            (framed.len() as u64, body.len() as u64, len as u64),
        );
        framed.extend_from_slice(body);
    }
    if cursor != end || used != bodies.len() {
        return Err("a recorded function is outside CODE".into());
    }
    let (mut rebuilt, layout) =
        bald_wasm_incr_reframe::rebuild(&image, &framed, places, fields, opts, &snapshot.offsets)
            .map_err(|e| format!("{e:#}"))?;
    for reference in &mut snapshot.offsets {
        if reference.width == 0 {
            reference.body = layout
                .offset(reference.body)
                .ok_or("partial function target is outside CODE")?;
            continue;
        }
        let at = layout
            .offset(reference.at)
            .ok_or("function offset field is outside retained sections")?;
        let body = layout
            .offset(reference.body)
            .ok_or("function offset target is outside CODE")?;
        let value = reference
            .value(body, layout.code_base)
            .map_err(|e| e.to_string())?;
        let at_index = usize::try_from(at).map_err(|_| "function offset place overflow")?;
        rebuilt
            .get_mut(
                at_index
                    ..at_index
                        .checked_add(value.len())
                        .ok_or("function offset range overflow")?,
            )
            .ok_or("function offset field exceeds output")?
            .copy_from_slice(&value);
        reference.at = at;
        reference.body = body;
    }
    let map = map
        .map(|bytes| super::map::rewrite(bytes, &layout))
        .transpose()?;
    let shift = |place: &mut Place| -> Result<(), String> {
        if let Place::At(at) = place {
            *at = layout
                .offset(*at)
                .ok_or("a recorded placement is outside retained sections")?;
        }
        Ok(())
    };
    for member in snapshot.files.iter_mut().flat_map(|f| &mut f.members) {
        let MemberKind::Linked(object) = &mut member.kind else {
            continue;
        };
        for code in &mut object.code {
            if let Place::At(at) = code.chunk.place
                && let Some(&(_, size, _)) = layout.bodies.get(&at)
            {
                code.span = size;
            }
            shift(&mut code.chunk.place)?;
        }
        for data in &mut object.data {
            shift(&mut data.place)?;
        }
    }
    let len = rebuilt.len() as u64;
    *writes = vec![(0, rebuilt)];
    Ok(Reflow { size: len, map })
}
