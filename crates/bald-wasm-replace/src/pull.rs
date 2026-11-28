//! Pull-ins: definitions the previous link left out, as unused, that the
//! placed inputs now use. Each comes from the unchanged input that defines
//! it, placed as the link would have: its live chunks stay where they are,
//! and only the chunks the patch comes to use are placed anew.
use crate::{Old, Placing};
use bald_wasm_object::object::Object;
use bald_wasm_replace_image::Image;
use bald_wasm_replace_state::State;
use hashbrown::HashMap;

/// The link's inputs, as a patch may pull from them.
pub trait Inputs<'a> {
    /// The direct input the state records under a stable name: (path, bytes).
    fn open(&self, name: &str) -> Option<(String, &'a [u8])>;
    /// The archive member that defines `symbol`, from the first archive
    /// that does: (its stable name, bytes).
    fn member(&self, symbol: &str) -> Option<(String, &'a [u8])>;
}

/// An input a patch pulls from: its record in the state, if the link
/// placed anything of it, and its stable name.
pub(crate) struct Pull {
    pub record: Option<usize>,
    pub name: String,
}

/// A chunk of a placing: (placing, is data, index).
type ChunkRef = (usize, bool, usize);

/// A pulled object's placing, its live chunks where its record has them.
fn placing<'a>(
    opts: &bald_wasm_options::Options,
    state: &State,
    pull: Pull,
    (path, bytes): (String, &'a [u8]),
) -> Result<Placing<'a>, String> {
    let object = bald_wasm_parse::parse::parse_for_link(opts, path.clone(), bytes)
        .map_err(|_| format!("{path} does not parse"))?;
    let mut functions = HashMap::new();
    let mut data = HashMap::new();
    if let Some(record) = pull.record.map(|o| &state.objects[o]) {
        for f in &record.functions {
            bald_wasm_replace_image::unique(&mut functions, (f.name.as_str(), f.local), f.body);
        }
        for d in &record.data {
            bald_wasm_replace_image::unique(&mut data, (d.name.as_str(), d.local), d.address);
        }
    } else {
        // A member the link did not load: loading it may do no more than
        // define what the patch uses.
        let exported = object.symbols.iter().any(|s| !s.undefined() && s.flags & 0xa0 != 0);
        if exported || !object.constructors.is_empty() || !object.comdats.is_empty() || !object.exports.is_empty() {
            return Err(format!("{} would bring constructors, exports or COMDATs", pull.name));
        }
    }
    let mut bodies = vec![None; object.code.len()];
    let mut segments = vec![None; object.data.len()];
    for s in object.symbols.iter().filter(|s| !s.undefined() && !s.name.is_empty()) {
        match s.kind {
            0 => {
                let Some(ci) = (s.index as usize).checked_sub(object.imports.len()) else { continue };
                if let (Some(slot), Some(&Some(body))) = (bodies.get_mut(ci), functions.get(&(s.name, s.local()))) {
                    *slot = Some(body);
                }
            }
            1 => {
                if let (Some(slot), Some(&Some(at))) =
                    (segments.get_mut(s.index as usize), data.get(&(s.name, s.local())))
                {
                    *slot = Some(at - s.offset);
                }
            }
            _ => {}
        }
    }
    let (code, data) = (object.code.len(), object.data.len());
    Ok(Placing {
        object,
        bodies,
        segments,
        same: vec![false; code],
        pulled: Some(pull),
        want: (vec![false; code], vec![false; data]),
    })
}

/// Where a defined name is among the placings: the first definition.
fn define(defs: &mut HashMap<String, ChunkRef>, p: usize, object: &Object<'_>) {
    for s in object.symbols.iter().filter(|s| !s.undefined() && !s.local() && !s.name.is_empty()) {
        let chunk = match s.kind {
            0 => (s.index as usize).checked_sub(object.imports.len()).map(|ci| (p, false, ci)),
            1 => Some((p, true, s.index as usize)),
            _ => None,
        };
        if let Some(chunk) = chunk {
            defs.entry(s.name.to_owned()).or_insert(chunk);
        }
    }
}

/// Add the inputs that define what the placings use but the link does
/// not have, wanting just the chunks the placings come to use.
pub(crate) fn pull<'a>(
    opts: &bald_wasm_options::Options,
    image: &Image<'_>,
    (state, old): (&State, &Old<'_>),
    placings: &mut Vec<Placing<'a>>,
    inputs: &dyn Inputs<'a>,
) -> Result<(), String> {
    let mut dead: HashMap<&str, usize> = HashMap::new();
    for (o, object) in state.objects.iter().enumerate() {
        for name in &object.dead {
            dead.entry(name.as_str()).or_insert(o);
        }
    }
    let mut defs = HashMap::new();
    let mut work = Vec::new();
    for (p, placing) in placings.iter().enumerate() {
        define(&mut defs, p, &placing.object);
        work.extend((0..placing.object.code.len()).map(|ci| (p, false, ci)));
        work.extend((0..placing.object.data.len()).map(|di| (p, true, di)));
    }
    let records: HashMap<&str, usize> = (state.objects.iter().enumerate()).map(|(o, r)| (r.name.as_str(), o)).collect();
    let mut pulled: hashbrown::HashSet<String> = hashbrown::HashSet::new();
    while let Some((p, is_data, c)) = work.pop() {
        let object = &placings[p].object;
        let chunk = if is_data { &object.data[c] } else { &object.code[c] };
        let mut uses = Vec::new();
        let mut missing = None;
        for r in object.relocs(chunk).iter().filter(|r| !matches!(r.kind, 6 | 8 | 9)) {
            let Some(s) = object.symbols.get(r.index()) else { continue };
            match (s.kind, s.undefined()) {
                (0, false) => {
                    uses.extend((s.index as usize).checked_sub(object.imports.len()).map(|ci| (p, false, ci)))
                }
                (1, false) => uses.push((p, true, s.index as usize)),
                (0 | 1, true) => {
                    let import = object.imports.get(s.index as usize).filter(|_| s.kind == 0);
                    if import.is_some_and(|i| image.imports.contains_key(&(i.module, i.name))) {
                        continue;
                    }
                    if let Some(&chunk) = defs.get(s.name) {
                        uses.push(chunk);
                        continue;
                    }
                    let had = match s.kind {
                        0 => bald_wasm_replace_image::kept(&old.functions, &old.replaced, s.name).is_some(),
                        _ => bald_wasm_replace_image::kept(&old.data, &old.replaced, s.name).is_some(),
                    };
                    if !had {
                        missing = Some(s.name);
                        break;
                    }
                }
                _ => {}
            }
        }
        if let Some(name) = missing {
            // Its definer joins the placings, and this chunk is scanned again:
            // a direct input that left it out, or else an archive's member.
            let (pull, input) = match dead.get(name) {
                Some(&o) => {
                    let record = &state.objects[o].name;
                    let input = inputs.open(record).ok_or_else(|| format!("{record} is not an input now"))?;
                    (Pull { record: Some(o), name: record.clone() }, input)
                }
                None => {
                    let (member, bytes) = inputs.member(name).ok_or_else(|| format!("{name} is not defined"))?;
                    let pull = Pull { record: records.get(member.as_str()).copied(), name: member.clone() };
                    (pull, (member, bytes))
                }
            };
            if pull.record.is_some_and(|o| old.replaced.contains(&o)) || !pulled.insert(pull.name.clone()) {
                return Err(format!("{name} is not defined where it was"));
            }
            let at = placings.len();
            placings.push(placing(opts, state, pull, input)?);
            define(&mut defs, at, &placings[at].object);
            work.push((p, is_data, c));
        }
        for (q, data, ci) in uses {
            let placing = &mut placings[q];
            let Some(pull) = &placing.pulled else { continue };
            let (wanted, placed) = match data {
                true => (&mut placing.want.1[ci], placing.segments[ci].is_some()),
                false => (&mut placing.want.0[ci], placing.bodies[ci].is_some()),
            };
            if *wanted || placed {
                continue;
            }
            // A loaded input's chunk without a place must be one it left out.
            if let Some(record) = pull.record.map(|o| &state.objects[o]) {
                let unplaced = if data { &record.unplaced.1 } else { &record.unplaced.0 };
                if unplaced.binary_search(&(ci as u32)).is_err() {
                    return Err(format!("a chunk of {} has no place the state knows", pull.name));
                }
            }
            if data && (placing.object.data_passive[ci] || placing.object.data[ci].tls) {
                return Err(format!("{} has passive or thread-local data", pull.name));
            }
            *wanted = true;
            work.push((q, data, ci));
        }
    }
    Ok(())
}
