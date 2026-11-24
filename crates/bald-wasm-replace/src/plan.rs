//! Plan a re-placing patch: where every function and datum of the inputs
//! it replaces goes, and the bytes to write.
use bald_wasm_replace_image::{Image, uleb};
use crate::{Old, Placing, Plan, Resolver, decode, padded};
use bald_wasm_object::object::Object;
use bald_wasm_replace_state::State;
use hashbrown::HashSet;

fn leb(out: &mut Vec<u8>, mut value: u64) {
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

fn leb_len(value: u64) -> usize {
    let mut out = Vec::new();
    leb(&mut out, value);
    out.len()
}

/// The relocated bytes of `placing`'s code chunk `ci`.
fn relocated(resolver: &mut Resolver<'_, '_>, oi: usize, placing: &Placing<'_>, ci: usize) -> Result<Vec<u8>, String> {
    let chunk = &placing.object.code[ci];
    let mut bytes = chunk.bytes.to_vec();
    for r in placing.object.relocs(chunk).iter() {
        let value = resolver.value(oi, placing, &r)?;
        let field = bytes.get_mut(r.offset..r.offset + r.width()).ok_or("a relocation lies outside its function")?;
        r.write_value(field, value).map_err(|e| e.to_string())?;
    }
    Ok(bytes)
}

/// A slot's body that calls function `target`, of type `ty`, with its
/// arguments: what an outgrown slot holds.
fn thunk(image: &Image<'_>, ty: u32, target: u32, span: usize) -> Option<Vec<u8>> {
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

/// The patch for `inputs` (path, bytes), replacing the `replaced` inputs
/// the state names, over `bytes`, the output as `state` describes it.
pub fn plan(
    opts: &bald_wasm_options::Options,
    bytes: &[u8],
    state: &State,
    replaced: &HashSet<&str>,
    inputs: &[(String, &[u8])],
) -> Result<Plan, String> {
    let image = Image::read(bytes)?;
    let old = Old::of(state, replaced, &image);
    let mut placings = Vec::new();
    for (path, data) in inputs {
        let object = bald_wasm_parse::parse::parse_for_link(opts, path.clone(), data)
            .map_err(|_| format!("{path} does not parse"))?;
        if object.data_passive.iter().any(|&p| p) || object.data.iter().any(|d| d.tls) {
            return Err(format!("{path} has passive or thread-local data"));
        }
        let (code, data) = (object.code.len(), object.data.len());
        placings.push(Placing {
            object,
            bodies: vec![None; code],
            segments: vec![None; data],
            same: vec![false; code],
        });
    }
    // Functions keep their slots by name; global data its address.
    let mut taken = HashSet::new();
    for placing in &mut placings {
        let object = &placing.object;
        for s in object.symbols.iter().filter(|s| !s.undefined() && !s.name.is_empty()) {
            match s.kind {
                0 => {
                    let Some(ci) = (s.index as usize).checked_sub(object.imports.len()) else { continue };
                    let slot = if s.local() {
                        old.locals.get(s.name).copied().flatten()
                    } else {
                        match old.functions.get(s.name) {
                            Some(Some((body, owner))) if old.replaced.contains(owner) => Some(*body),
                            Some(_) => return Err(format!("{} is defined twice", s.name)),
                            None => None,
                        }
                    };
                    if let Some(slot) = slot.filter(|&slot| taken.insert(slot)) {
                        placing.bodies[ci] = Some(slot);
                    }
                }
                1 if !s.local() => {
                    if let Some(Some((address, owner))) = old.data.get(s.name) {
                        if !old.replaced.contains(owner) {
                            return Err(format!("{} is defined twice", s.name));
                        }
                        placing.segments[s.index as usize] = Some(address - s.offset);
                    }
                }
                _ => {}
            }
        }
    }
    let mut resolver = Resolver {
        image: &image,
        old: &old,
        types: Default::default(),
        functions: Default::default(),
        data: Default::default(),
    };
    // A slotted function whose bytes outside its relocated fields are its
    // slot's is the same function: what its fields hold says where its
    // local targets are.
    for (oi, placing) in placings.iter_mut().enumerate() {
        for ci in 0..placing.object.code.len() {
            let Some(slot) = placing.bodies[ci] else { continue };
            let (at, len) = image.bodies[slot as usize];
            let old_body = &bytes[at..at + len];
            let chunk = &placing.object.code[ci];
            let Some(new) = padded(chunk.bytes, len) else { continue };
            let relocs: Vec<_> = placing.object.relocs(chunk).iter().collect();
            let mut mask = vec![false; len];
            for r in &relocs {
                mask.get_mut(r.offset..r.offset + r.width()).into_iter().flatten().for_each(|m| *m = true);
            }
            if (0..len).any(|i| !mask[i] && new[i] != old_body[i]) {
                continue;
            }
            let mut same = true;
            for r in &relocs {
                let Some(value) = decode(&old_body[r.offset..r.offset + r.width()], r.kind) else {
                    same = false;
                    break;
                };
                let symbol = placing.object.symbols.get(r.index());
                match (r.kind, symbol) {
                    (3..=5, Some(s)) if !s.undefined() && s.kind == 1 => {
                        let base = (value as u64).wrapping_sub(r.addend as u64).wrapping_sub(s.offset) & 0xffff_ffff;
                        let segment = &mut placing.segments[s.index as usize];
                        same &= *segment.get_or_insert(base) == base;
                    }
                    (0, Some(s)) if !s.undefined() => {
                        let Some(ci2) = (s.index as usize).checked_sub(placing.object.imports.len()) else { continue };
                        let body = (value as u64)
                            .checked_sub(u64::from(image.import_count))
                            .and_then(|b| u32::try_from(b).ok());
                        match (placing.bodies[ci2], body) {
                            (Some(have), Some(body)) => same &= have == body,
                            (None, Some(body)) if taken.insert(body) => placing.bodies[ci2] = Some(body),
                            _ => same = false,
                        }
                    }
                    _ => {}
                }
            }
            if same {
                // Any target still unknown is checked when the bytes are.
                let _ = oi;
                placing.same[ci] = true;
            }
        }
    }
    // Read-only constants no function told of, by their bytes.
    for placing in &mut placings {
        for di in 0..placing.object.data.len() {
            let chunk = &placing.object.data[di];
            let read_only = placing.object.data_names.get(di).is_some_and(|n| n.starts_with(".rodata"));
            if placing.segments[di].is_none() && read_only && chunk.relocs.is_empty() {
                placing.segments[di] = old.constants.get(chunk.bytes).copied();
            }
        }
    }
    // The rest is new: it goes in the memory room, zeros needing no bytes.
    let (mut free, room_end) = state.memory;
    let mut new_data = Vec::new();
    for (oi, placing) in placings.iter_mut().enumerate() {
        for di in 0..placing.segments.len() {
            if placing.segments[di].is_some() {
                continue;
            }
            let chunk = &placing.object.data[di];
            let at = free.next_multiple_of(1u64 << chunk.alignment().min(16));
            free = at + chunk.bytes.len() as u64;
            if free > room_end {
                return Err("the memory room is used up".into());
            }
            placing.segments[di] = Some(at);
            if chunk.bytes.iter().any(|&b| b != 0) || !chunk.relocs.is_empty() {
                new_data.push((at, oi, di));
            }
        }
    }
    // New functions follow the last body.
    let mut next = image.bodies.len() as u32;
    let mut appended: Vec<(usize, usize)> = Vec::new();
    for (oi, placing) in placings.iter_mut().enumerate() {
        for ci in 0..placing.bodies.len() {
            if placing.bodies[ci].is_none() {
                placing.bodies[ci] = Some(next);
                appended.push((oi, ci));
                next += 1;
            }
        }
    }
    for placing in &placings {
        let object = &placing.object;
        for s in object.symbols.iter().filter(|s| !s.undefined() && !s.local() && !s.name.is_empty()) {
            match s.kind {
                0 => {
                    let ci = (s.index as usize).checked_sub(object.imports.len());
                    if let Some(body) = ci.and_then(|ci| placing.bodies.get(ci).copied().flatten()) {
                        resolver.functions.insert(s.name.to_owned(), body);
                    }
                }
                1 => {
                    if let Some(base) = placing.segments.get(s.index as usize).copied().flatten() {
                        resolver.data.insert(s.name.to_owned(), base + s.offset);
                    }
                }
                _ => {}
            }
        }
    }
    let mut writes = Vec::new();
    let mut outgrown = hashbrown::HashMap::new();
    let mut new_bodies: Vec<(u32, Vec<u8>, u32)> = Vec::new();
    for (oi, placing) in placings.iter().enumerate() {
        for ci in 0..placing.bodies.len() {
            let body = placing.bodies[ci].unwrap_or(u32::MAX);
            let fresh = appended.contains(&(oi, ci));
            if placing.same[ci] && !fresh {
                // Its fields resolve as the slot's hold, or it is not the same.
                let relocatedbody = relocated(&mut resolver, oi, placing, ci)?;
                let (at, len) = image.bodies[body as usize];
                if padded(&relocatedbody, len).as_deref() == Some(&bytes[at..at + len]) {
                    continue;
                }
            }
            let new = relocated(&mut resolver, oi, placing, ci)?;
            let ty = placing.object.functions[ci];
            let ty = (0..image.types.len() as u32)
                .find(|&t| placing.object.type_info.equivalent(ty, &image.types, t))
                .ok_or("a function needs a new type")?;
            if fresh {
                new_bodies.push((body, new, ty));
                continue;
            }
            let (at, len) = image.bodies[body as usize];
            match padded(&new, len) {
                Some(slot) => writes.push((at as u64, slot)),
                None => {
                    // Outgrown: the body goes last, its slot calls it.
                    let target = next;
                    next += 1;
                    outgrown.insert(body, target);
                    let call = thunk(&image, image.function_types[body as usize], image.import_count + target, len)
                        .ok_or("an outgrown slot cannot hold a call")?;
                    writes.push((at as u64, call));
                    new_bodies.push((target, new, ty));
                }
            }
        }
    }
    new_bodies.sort_by_key(|(body, ..)| *body);
    let mut segments = Vec::new();
    for &(at, oi, di) in &new_data {
        let placing = &placings[oi];
        let chunk = &placing.object.data[di];
        let mut contents = chunk.bytes.to_vec();
        for r in placing.object.relocs(chunk).iter() {
            let value = resolver.value(oi, placing, &r)?;
            let field = contents.get_mut(r.offset..r.offset + r.width()).ok_or("a relocation lies outside its data")?;
            r.write_value(field, value).map_err(|e| e.to_string())?;
        }
        segments.push((at, contents));
    }
    append_data(&image, bytes, &segments, &mut writes)?;
    let mut placed_at = hashbrown::HashMap::new();
    let size = append(&image, bytes, &new_bodies, &placings, &appended, &mut writes, &mut placed_at)?;
    // Each body's code offset, an outgrown one's where it went.
    let code_payload = image.section(10).ok_or("no CODE")?.payload;
    let offset = |body: u32| -> Option<u64> {
        let body = outgrown.get(&body).copied().unwrap_or(body);
        let at = placed_at.get(&body).copied().or_else(|| image.bodies.get(body as usize).map(|b| b.0))?;
        Some((at - code_payload) as u64)
    };
    let customs = crate::dwarf::plan(&image, bytes, state, replaced, &placings, &mut resolver, &offset, &mut writes)?;
    let mut state = updated(state, replaced, &placings, inputs, customs);
    state.memory.0 = free;
    Ok(Plan { writes, size, state })
}

/// Append data `segments` (address, bytes) to DATA, in the room after it.
fn append_data(
    image: &Image<'_>,
    bytes: &[u8],
    segments: &[(u64, Vec<u8>)],
    writes: &mut Vec<(u64, Vec<u8>)>,
) -> Result<(), String> {
    if segments.is_empty() {
        return Ok(());
    }
    let index = image.sections.iter().position(|s| s.id == 11).ok_or("no DATA")?;
    let data = image.sections[index];
    if !image.is_room(index + 1) || data.payload - data.start != 6 || image.section(12).is_some() {
        return Err("DATA has no room after it".into());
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

/// Append `bodies` to CODE and the function and name sections, in the
/// room after them; returns the output's new size.
fn append(
    image: &Image<'_>,
    bytes: &[u8],
    bodies: &[(u32, Vec<u8>, u32)],
    placings: &[Placing<'_>],
    appended: &[(usize, usize)],
    writes: &mut Vec<(u64, Vec<u8>)>,
    placed_at: &mut hashbrown::HashMap<u32, usize>,
) -> Result<u64, String> {
    if bodies.is_empty() {
        return Ok(bytes.len() as u64);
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
    // The function section and the prefix after it, in the room before CODE.
    let functions = image.section(3).ok_or("no function section")?;
    if !image.is_room(code_index - 1) {
        return Err("the sections before CODE have no room".into());
    }
    let prefix_room = image.sections[code_index - 1];
    let mut section = Vec::new();
    leb(&mut section, count);
    for &ty in &image.function_types {
        leb(&mut section, u64::from(ty));
    }
    for (_, _, ty) in bodies {
        leb(&mut section, u64::from(*ty));
    }
    let mut prefix = vec![3];
    leb(&mut prefix, section.len() as u64);
    prefix.extend(section);
    prefix.extend_from_slice(&bytes[functions.end..prefix_room.start]);
    let left = (prefix_room.end - functions.start)
        .checked_sub(prefix.len() + bald_wasm_room::FRAMING)
        .ok_or("the room before CODE is used up")?;
    prefix.push(0);
    prefix.extend(bald_wasm_room::padded((1 + bald_wasm_room::NAME.len() + left) as u32));
    prefix.push(bald_wasm_room::NAME.len() as u8);
    prefix.extend(bald_wasm_room::NAME.as_bytes());
    prefix.resize(prefix_room.end - functions.start, 0);
    writes.push((functions.start as u64, prefix));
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
            leb(&mut sub, n + appended.len() as u64);
            sub.extend_from_slice(&bytes[p..end]);
            for &(oi, ci) in appended {
                let placing = &placings[oi];
                let index = u64::from(image.import_count) + u64::from(placing.bodies[ci].unwrap_or(0));
                let name = (placing.object.symbols.iter())
                    .find(|s| s.kind == 0 && !s.undefined() && s.index as usize == ci + placing.object.imports.len())
                    .map_or("", |s| s.name);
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
    Ok(size as u64)
}

/// The state after the patch: the replaced inputs' records give way to the
/// placed inputs'.
fn updated(
    state: &State,
    replaced: &HashSet<&str>,
    placings: &[Placing<'_>],
    inputs: &[(String, &[u8])],
    customs: Vec<Vec<bald_wasm_replace_state::Custom>>,
) -> State {
    use bald_wasm_replace_state::{Data, Function, Object as Record};
    let mut objects: Vec<Record> =
        (state.objects.iter()).filter(|o| !replaced.contains(o.name.as_str())).cloned().collect();
    for ((placing, (path, _)), customs) in placings.iter().zip(inputs).zip(customs) {
        let object: &Object<'_> = &placing.object;
        let defined =
            |kind| object.symbols.iter().filter(move |s| s.kind == kind && !s.undefined() && !s.name.is_empty());
        let functions = defined(0)
            .filter_map(|s| {
                let body =
                    placing.bodies.get((s.index as usize).checked_sub(object.imports.len())?).copied().flatten()?;
                Some(Function { name: s.name.to_owned(), local: s.local(), body })
            })
            .collect();
        let data = defined(1)
            .filter_map(|s| {
                let base = placing.segments.get(s.index as usize).copied().flatten()?;
                let read_only = object.data_names.get(s.index as usize).is_some_and(|n| n.starts_with(".rodata"));
                Some(Data {
                    name: s.name.to_owned(),
                    local: s.local(),
                    address: base + s.offset,
                    size: s.size,
                    read_only,
                })
            })
            .collect();
        let name = bald_input_name::stable_input_name(path).into_owned();
        objects.push(Record { name, functions, data, customs });
    }
    State { output: state.output, memory: state.memory, replaced: true, objects }
}
