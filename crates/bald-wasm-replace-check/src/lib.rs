//! What a re-placing WebAssembly patch must find unchanged to keep every
//! other input where it is: what the link makes of the replaced inputs
//! beyond their symbols' places, and the bindings other inputs have.
use bald_wasm_object::object::Object;
use bald_wasm_replace_state::State;
use hashbrown::{HashMap, HashSet};

fn hash(parts: &[&[u8]]) -> u64 {
    let mut bytes = Vec::new();
    for part in parts {
        bytes.extend((part.len() as u64).to_le_bytes());
        bytes.extend_from_slice(part);
    }
    twox_hash::XxHash3_128::oneshot(&bytes) as u64
}

/// The object's constructors (priority and function) and the exports it
/// names itself, hashed and sorted: a patch places neither.
pub fn interface(object: &Object<'_>) -> Vec<u64> {
    let name = |symbol: usize| object.symbols.get(symbol).map_or("", |s| s.name).as_bytes();
    let constructors =
        object.constructors.iter().map(|&(priority, symbol)| hash(&[b"ctor", &priority.to_le_bytes(), name(symbol)]));
    let exports = object.exports.iter().map(|(export, _)| hash(&[b"export", export.as_bytes()]));
    // WASM_SYM_EXPORTED.
    let exported = (object.symbols.iter())
        .filter(|s| !s.undefined() && s.flags & 0x20 != 0)
        .map(|s| hash(&[b"exported", s.name.as_bytes()]));
    let mut items: Vec<u64> = constructors.chain(exports).chain(exported).collect();
    items.sort_unstable();
    items
}

/// The object's [`interface`] and [`uses`].
pub fn link_facts(object: &Object<'_>) -> (Vec<u64>, Vec<String>) {
    (interface(object), uses(object))
}

/// The global names the object refers to and does not define.
pub fn uses(object: &Object<'_>) -> Vec<String> {
    let mut names: Vec<String> = (object.symbols.iter())
        .filter(|s| s.undefined() && !s.local() && !s.name.is_empty() && s.kind <= 1)
        .map(|s| s.name.to_owned())
        .collect();
    names.sort_unstable();
    names.dedup();
    names
}

/// The global functions and data an object defines, each with whether it
/// is a strong definition.
fn defined<'o>(object: &'o Object<'_>) -> impl Iterator<Item = (&'o str, bool)> {
    (object.symbols.iter())
        .filter(|s| s.kind <= 1 && !s.undefined() && !s.local() && !s.name.is_empty())
        .map(|s| (s.name, !s.weak()))
}

/// The global names an object's record places, each with whether it is a
/// strong definition.
fn strengths(o: &bald_wasm_replace_state::Object) -> impl Iterator<Item = (&str, bool)> {
    let functions = o.functions.iter().filter(|f| !f.local).map(|f| (f.name.as_str(), !f.weak));
    functions.chain(o.data.iter().filter(|d| !d.local).map(|d| (d.name.as_str(), !d.weak)))
}

/// Whether `inputs` may take the place of the `replaced` objects of
/// `state` with every other input left where it is, as a full link of
/// them would leave it; else why not.
/// `exports` are the command line's: (`--export-all`, names it exports).
pub fn bindings(
    state: &State,
    replaced: &HashSet<&str>,
    inputs: &[&Object<'_>],
    (all, named): (bool, &[&str]),
) -> Result<(), String> {
    exported(all, named, state, replaced, inputs)?;
    let (old, unchanged): (Vec<_>, Vec<_>) = state.objects.iter().partition(|o| replaced.contains(o.name.as_str()));
    let mut before: Vec<u64> = old.iter().flat_map(|o| o.interface.iter().copied()).collect();
    let mut after: Vec<u64> = inputs.iter().flat_map(|o| interface(o)).collect();
    before.sort_unstable();
    after.sort_unstable();
    if before != after {
        return Err("the edit changes constructors or exports".into());
    }
    // Whether each name the replaced inputs define has a strong
    // definition among them, before and after.
    let mut strong: HashMap<&str, (bool, bool)> = HashMap::new();
    for o in &old {
        for (name, is_strong) in strengths(o) {
            strong.entry(name).or_default().0 |= is_strong;
        }
    }
    for (name, is_strong) in inputs.iter().flat_map(|o| defined(o)) {
        strong.entry(name).or_default().1 |= is_strong;
    }
    // A name another input defines binds to a strong definition if there is
    // one; one the edit stops defining must not be another input's to use.
    let changed: HashSet<&str> = strong.iter().filter(|(_, (a, b))| a != b).map(|(&name, _)| name).collect();
    let now: HashSet<&str> = inputs.iter().flat_map(|o| defined(o)).map(|(name, _)| name).collect();
    let gone: HashSet<&str> =
        old.iter().flat_map(|o| strengths(o)).map(|(name, _)| name).filter(|n| !now.contains(n)).collect();
    if changed.is_empty() && gone.is_empty() {
        return Ok(());
    }
    for o in &unchanged {
        // Its copies the link left out (a COMDAT another input's won) too.
        let mut defines = strengths(o).map(|(name, _)| name).chain(o.dead.iter().map(String::as_str));
        if let Some(name) = defines.find(|name| changed.contains(name) || gone.contains(name)) {
            return Err(format!("the edit changes which definition of `{name}` another input binds to"));
        }
        if let Some(name) = o.uses.iter().find(|name| gone.contains(name.as_str())) {
            return Err(format!("the edit removes `{name}`, which another input uses"));
        }
    }
    Ok(())
}

/// Whether the names the `replaced` objects of `state` define and those
/// `inputs` define differ in none the command line exports (`all` of them,
/// or those `named`): a patch neither adds nor drops an export.
fn exported(
    all: bool,
    named: &[&str],
    state: &State,
    replaced: &HashSet<&str>,
    inputs: &[&Object<'_>],
) -> Result<(), String> {
    if !all && named.is_empty() {
        return Ok(());
    }
    let before: HashSet<&str> = (state.objects.iter())
        .filter(|o| replaced.contains(o.name.as_str()))
        .flat_map(|o| strengths(o).map(|(name, _)| name))
        .collect();
    let after: HashSet<&str> = inputs.iter().flat_map(|o| defined(o)).map(|(name, _)| name).collect();
    let mut differ = before.symmetric_difference(&after).copied();
    match differ.find(|name| all || named.contains(name)) {
        Some(name) => Err(format!("the command line exports `{name}`, which the edit adds or removes")),
        None => Ok(()),
    }
}

/// The output type of `object`'s type `ty`: one of the image's `types`, or
/// one of `added` after them.
pub fn type_index(
    types: &bald_wasm_types::types::InputTypes,
    added: &mut Vec<Vec<u8>>,
    object: &Object<'_>,
    ty: u32,
) -> Result<u32, String> {
    if let Some(t) = (0..types.len() as u32).find(|&t| object.type_info.equivalent(ty, types, t)) {
        return Ok(t);
    }
    let shape = object.type_info.plain(ty).ok_or("a function needs a new type of a kind not re-placed")?;
    let at = match added.iter().position(|s| s.as_slice() == shape) {
        Some(at) => at,
        None => {
            added.push(shape.to_vec());
            added.len() - 1
        }
    };
    Ok((types.len() + at) as u32)
}

/// Whether no function that `moves` (name, old body, new body) to another
/// body is one an export or a table entry (by function index) names: they
/// would name its old body, as one of another type is placed last.
pub fn moved<'a>(
    exports: &HashSet<u32>,
    table: &HashMap<u32, u32>,
    imports: u32,
    moves: impl Iterator<Item = (&'a str, Option<u32>, Option<u32>)>,
) -> Result<(), String> {
    for (name, was, now) in moves {
        let Some(was) = was else { continue };
        let index = imports + was;
        if now != Some(was) && (exports.contains(&index) || table.contains_key(&index)) {
            return Err(format!("`{name}` moves, which an export or table entry names"));
        }
    }
    Ok(())
}

/// A relocated field's value as `kind` writes it.
pub fn decode(field: &[u8], kind: u8) -> Option<i64> {
    let width = bald_wasm_object::object::Reloc::width_for(kind);
    let value = match width {
        4 => i64::from(u32::from_le_bytes(field.try_into().ok()?)),
        5 => {
            let (mut value, mut shift) = (0u64, 0);
            for &byte in field.get(..5)? {
                value |= u64::from(byte & 0x7f) << shift;
                shift += 7;
            }
            value as i64
        }
        _ => return None,
    };
    let signed = matches!(kind, 1 | 4 | 11 | 12);
    Some(if width == 5 && signed && value & (1 << 34) != 0 { value - (1 << 35) } else { value })
}

/// The functions and data of `object` that have places, by its code
/// chunks' `bodies` and data segments' addresses (`segments`).
pub fn placed(
    object: &Object<'_>,
    bodies: &[Option<u32>],
    segments: &[Option<u64>],
) -> (Vec<bald_wasm_replace_state::Function>, Vec<bald_wasm_replace_state::Data>) {
    use bald_wasm_replace_state::{Data, Function};
    let defined = |kind| object.symbols.iter().filter(move |s| s.kind == kind && !s.undefined() && !s.name.is_empty());
    let functions = defined(0)
        .filter_map(|s| {
            let body = bodies.get((s.index as usize).checked_sub(object.imports.len())?).copied().flatten()?;
            Some(Function { name: s.name.to_owned(), local: s.local(), weak: s.weak(), body })
        })
        .collect();
    let data = defined(1)
        .filter_map(|s| {
            let base = segments.get(s.index as usize).copied().flatten()?;
            let read_only = object.data_names.get(s.index as usize).is_some_and(|n| n.starts_with(".rodata"));
            let (address, weak) = (base + s.offset, s.weak());
            Some(Data { name: s.name.to_owned(), local: s.local(), address, size: s.size, read_only, weak })
        })
        .collect();
    (functions, data)
}
