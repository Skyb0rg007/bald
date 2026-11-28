//! Plan a re-placing patch: where every function and datum of the inputs
//! it replaces goes, and the bytes to write.
use crate::{Old, Placing, Plan, Resolver};
use bald_wasm_object::object::Chunk;
use bald_wasm_replace_image::Image;
use bald_wasm_replace_image::append::{padded, thunk};

use bald_wasm_replace_state::State;
use hashbrown::HashSet;

/// A function's or datum's bytes, relocated.
fn relocated(
    resolver: &mut Resolver<'_, '_>,
    oi: usize,
    placing: &Placing<'_>,
    chunk: &Chunk,
) -> Result<Vec<u8>, String> {
    let mut bytes = chunk.bytes.to_vec();
    for r in placing.object.relocs(chunk).iter() {
        let value = resolver.value(oi, placing, &r)?;
        let field = bytes.get_mut(r.offset..r.offset + r.width()).ok_or("a relocation lies outside its chunk")?;
        r.write_value(field, value).map_err(|e| e.to_string())?;
    }
    Ok(bytes)
}

/// The patch for `inputs` (path, bytes), replacing the `replaced` inputs
/// the state names, over `bytes`, the output as `state` describes it.
pub fn plan<'a>(
    opts: &bald_wasm_options::Options,
    bytes: &[u8],
    state: &State,
    replaced: &HashSet<&str>,
    inputs: &[(String, &'a [u8])],
    pull_from: &dyn crate::pull::Inputs<'a>,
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
            pulled: None,
            want: (vec![true; code], vec![true; data]),
        });
    }
    let named: Vec<&str> = opts.exports.iter().chain(&opts.export_if_defined).map(String::as_str).collect();
    let objects: Vec<_> = placings.iter().map(|p| &p.object).collect();
    bald_wasm_replace_check::bindings(state, replaced, &objects, (opts.export_all, &named))?;
    let owned: HashSet<u32> = old.owned.values().copied().chain(old.locals.values().flatten().copied()).collect();
    // Data that keeps its address, to take its new bytes there.
    let mut kept: Vec<Vec<bool>> = placings.iter().map(|p| vec![false; p.segments.len()]).collect();
    // Functions keep their slots by name; global data its address.
    let mut taken = HashSet::new();
    // Data addresses claimed: no second datum takes one an old field names.
    let mut claimed = bald_wasm_replace_image::Claimed::default();
    for (oi, placing) in placings.iter_mut().enumerate() {
        let object = &placing.object;
        for s in object.symbols.iter().filter(|s| !s.undefined() && !s.name.is_empty()) {
            match s.kind {
                0 => {
                    let Some(ci) = (s.index as usize).checked_sub(object.imports.len()) else { continue };
                    // A name an unchanged input defines too is the same item:
                    // this copy goes last, references keep the one they have.
                    let slot = match s.local() {
                        true => old.locals.get(s.name).copied().flatten(),
                        false => old.owned.get(s.name).copied(),
                    };
                    // A slot keeps its type: a function of another, as a
                    // renumbered closure has, goes last.
                    let typed = |slot: &u32| {
                        let ty = image.function_types.get(*slot as usize).copied();
                        ty.is_some_and(|t| object.type_info.equivalent(object.functions[ci], &image.types, t))
                    };
                    if let Some(slot) = slot.filter(typed).filter(|&slot| taken.insert(slot)) {
                        placing.bodies[ci] = Some(slot);
                    }
                }
                1 if !s.local() => {
                    if let Some(&address) = old.owned_data.get(s.name) {
                        // Unchanged inputs may hold this address: its datum
                        // stays there or the patch is declined.
                        let di = s.index as usize;
                        let len = object.data.get(di).map_or(0, |chunk| chunk.bytes.len() as u64);
                        let base = address
                            .checked_sub(s.offset)
                            .filter(|&base| old.room.fits(base, len))
                            .ok_or_else(|| format!("{} outgrew its data's place", s.name))?;
                        placing.segments[di] = Some(base);
                        claimed.claim(base, len);
                        kept[oi][di] = true;
                    }
                }
                _ => {}
            }
        }
    }
    let mut resolver = Resolver {
        new_types: Vec::new(),
        new_table: Vec::new(),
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
                let Some(value) = bald_wasm_replace_check::decode(&old_body[r.offset..][..r.width()], r.kind) else {
                    same = false;
                    break;
                };
                let symbol = placing.object.symbols.get(r.index());
                match (r.kind, symbol) {
                    (3..=5, Some(s)) if !s.undefined() && s.kind == 1 => {
                        let base = (value as u64).wrapping_sub(r.addend as u64).wrapping_sub(s.offset) & 0xffff_ffff;
                        let di = s.index as usize;
                        let segment = &mut placing.segments[di];
                        match *segment {
                            Some(have) => same &= have == base,
                            // Its old place, if this datum fits in what was there.
                            None if old.room.fits(base, placing.object.data[di].bytes.len() as u64)
                                && claimed.claim(base, placing.object.data[di].bytes.len() as u64) =>
                            {
                                *segment = Some(base);
                                kept[oi][di] = true;
                            }
                            None => same = false,
                        }
                    }
                    (0, Some(s)) if !s.undefined() => {
                        let Some(ci2) = (s.index as usize).checked_sub(placing.object.imports.len()) else { continue };
                        let body = (value as u64)
                            .checked_sub(u64::from(image.import_count))
                            .and_then(|b| u32::try_from(b).ok());
                        match (placing.bodies[ci2], body) {
                            (Some(have), Some(body)) => same &= have == body,
                            // Only a slot the replaced inputs had: another's stays theirs.
                            (None, Some(body))
                                if owned.contains(&body)
                                    && image.function_types.get(body as usize).is_some_and(|&t| {
                                        placing.object.type_info.equivalent(
                                            placing.object.functions[ci2],
                                            &image.types,
                                            t,
                                        )
                                    })
                                    && taken.insert(body) =>
                            {
                                placing.bodies[ci2] = Some(body)
                            }
                            _ => same = false,
                        }
                    }
                    _ => {}
                }
            }
            if same {
                // Any target still unknown is checked when the bytes are.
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
                let at = old.constants.get(chunk.bytes).copied();
                placing.segments[di] = at.filter(|&at| claimed.claim(at, chunk.bytes.len() as u64));
            }
        }
    }
    let replacing = placings.len();
    crate::pull::pull(opts, &image, (state, &old), &mut placings, pull_from)?;
    // The rest is new: it goes in the memory room, zeros needing no bytes.
    let (mut free, room_end) = state.memory;
    let mut new_data = Vec::new();
    for (oi, placing) in placings.iter_mut().enumerate() {
        for di in 0..placing.segments.len() {
            if placing.segments[di].is_some() || !placing.want.1[di] {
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
            if placing.bodies[ci].is_none() && placing.want.0[ci] {
                placing.bodies[ci] = Some(next);
                appended.push((oi, ci));
                next += 1;
            }
        }
    }
    // An export or a table entry names a function by its index.
    let (owned, locals) = (&old.owned, &old.locals);
    let moves = placings.iter().flat_map(|p| {
        let named = p.object.symbols.iter().filter(|s| s.kind == 0 && !s.undefined() && !s.name.is_empty());
        named.map(move |s| {
            let was = if s.local() { locals.get(s.name).copied().flatten() } else { owned.get(s.name).copied() };
            let ci = (s.index as usize).checked_sub(p.object.imports.len());
            (s.name, was, ci.and_then(|ci| p.bodies.get(ci).copied().flatten()))
        })
    });
    bald_wasm_replace_check::moved(&image.exports, &image.table, image.import_count, moves)?;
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
            if !placing.want.0[ci] || (placing.pulled.is_some() && !fresh) {
                continue;
            }
            if placing.same[ci] && !fresh {
                // Its fields resolve as the slot's hold, or it is not the same.
                let relocatedbody = relocated(&mut resolver, oi, placing, &placing.object.code[ci])?;
                let (at, len) = image.bodies[body as usize];
                if padded(&relocatedbody, len).as_deref() == Some(&bytes[at..at + len]) {
                    continue;
                }
            }
            let new = relocated(&mut resolver, oi, placing, &placing.object.code[ci])?;
            let ty = resolver.type_index(&placing.object, placing.object.functions[ci])?;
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
    // Kept data takes its new bytes where it lies.
    for (oi, kept) in kept.iter().enumerate() {
        for di in (0..kept.len()).filter(|&di| kept[di] && placings[oi].want.1[di]) {
            let Some(at) = placings[oi].segments[di] else { continue };
            let contents = relocated(&mut resolver, oi, &placings[oi], &placings[oi].object.data[di])?;
            bald_wasm_replace_image::edit::rewrite_data(&image, bytes, at, contents, &mut writes, &mut segments);
        }
    }
    for &(at, oi, di) in &new_data {
        segments.push((at, relocated(&mut resolver, oi, &placings[oi], &placings[oi].object.data[di])?));
    }
    bald_wasm_replace_image::edit::append_data(&image, bytes, &segments, &mut writes)?;
    let mut placed_at = hashbrown::HashMap::new();
    let names: Vec<(u64, &str)> = (appended.iter())
        .map(|&(oi, ci)| {
            let placing = &placings[oi];
            let index = u64::from(image.import_count) + u64::from(placing.bodies[ci].unwrap_or(0));
            let name = (placing.object.symbols.iter())
                .find(|s| s.kind == 0 && !s.undefined() && s.index as usize == ci + placing.object.imports.len())
                .map_or("", |s| s.name);
            (index, name)
        })
        .collect();
    let (size, names_end) =
        bald_wasm_replace_image::append::code(&image, bytes, &new_bodies, &names, &mut writes, &mut placed_at)?;
    // Each body's code offset, an outgrown one's where it went.
    let code_payload = image.section(10).ok_or("no CODE")?.payload;
    let offset = |body: u32| -> Option<u64> {
        let body = outgrown.get(&body).copied().unwrap_or(body);
        let at = placed_at.get(&body).copied().or_else(|| image.bodies.get(body as usize).map(|b| b.0))?;
        Some((at - code_payload) as u64)
    };
    let debug_writes = writes.len();
    let (customs, made) = crate::dwarf::plan(
        &image,
        bytes,
        state,
        replaced,
        &placings[..replacing],
        &mut resolver,
        &offset,
        &mut writes,
    )?;
    // A rewritten name section moves what follows it, the sections a
    // patch appended among them: their writes go where they went.
    bald_wasm_replace_image::shifted(&mut writes[debug_writes..], names_end, size.wrapping_sub(bytes.len() as u64));
    let size = bald_wasm_replace_image::append::sections(size, made, &mut writes)?;
    let functions: Vec<u32> = new_bodies.iter().map(|(_, _, ty)| *ty).collect();
    bald_wasm_replace_image::edit::prefix(
        &image,
        bytes,
        (&resolver.new_types, &functions, &resolver.new_table),
        &mut writes,
    )?;
    let mut state = updated(state, replaced, &placings, inputs, customs);
    state.memory.0 = free;
    Ok(Plan { writes, size, state })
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
    use bald_wasm_replace_state::Object as Record;
    let mut objects: Vec<Record> =
        (state.objects.iter()).filter(|o| !replaced.contains(o.name.as_str())).cloned().collect();
    for ((placing, (path, _)), customs) in placings.iter().zip(inputs).zip(customs) {
        let (functions, data) = bald_wasm_replace_check::placed(&placing.object, &placing.bodies, &placing.segments);
        let name = bald_input_name::stable_input_name(path).into_owned();
        let (interface, uses) = bald_wasm_replace_check::link_facts(&placing.object);
        objects.push(Record { name, functions, data, customs, interface, uses, ..Default::default() });
    }
    // A pulled input's record gains what the patch placed of it.
    for placing in &placings[inputs.len()..] {
        let Some(pull) = &placing.pulled else { continue };
        let at = match objects.iter().position(|r| r.name == pull.name) {
            Some(at) => at,
            None => {
                let name = pull.name.clone();
                let all = |n: usize| (0..n as u32).collect();
                let unplaced = (all(placing.object.code.len()), all(placing.object.data.len()));
                let (interface, uses) = bald_wasm_replace_check::link_facts(&placing.object);
                objects.push(Record { name, unplaced, interface, uses, ..Default::default() });
                objects.len() - 1
            }
        };
        let record = &mut objects[at];
        (record.functions, record.data) =
            bald_wasm_replace_check::placed(&placing.object, &placing.bodies, &placing.segments);
        let now: HashSet<&str> = record.functions.iter().map(|f| f.name.as_str()).collect();
        let now_data: HashSet<&str> = record.data.iter().map(|d| d.name.as_str()).collect();
        record.dead.retain(|n| !now.contains(n.as_str()) && !now_data.contains(n.as_str()));
        record.unplaced.0.retain(|&c| !placing.want.0[c as usize]);
        record.unplaced.1.retain(|&c| !placing.want.1[c as usize]);
    }
    State { output: state.output, memory: state.memory, replaced: true, objects }
}
