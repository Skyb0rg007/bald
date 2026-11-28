//! The output a re-placing patch starts from: where its sections, bodies,
//! table entries and data are.
pub mod append;
pub mod edit;
pub mod filler;
pub mod strings;

use bald_wasm_room::{Section, uleb};
use hashbrown::HashMap;

fn u32_at(bytes: &[u8], at: &mut usize) -> Option<u32> {
    u32::try_from(uleb(bytes, at)?).ok()
}

fn name<'a>(bytes: &'a [u8], at: &mut usize) -> Option<&'a str> {
    let len = usize::try_from(uleb(bytes, at)?).ok()?;
    let name = std::str::from_utf8(bytes.get(*at..*at + len)?).ok()?;
    *at += len;
    Some(name)
}

/// An `i32.const` offset expression's value.
fn constant(bytes: &[u8], at: &mut usize) -> Option<u64> {
    if *bytes.get(*at)? != 0x41 {
        return None;
    }
    *at += 1;
    // A signed LEB; addresses fit 32 bits.
    let value = uleb(bytes, at)?;
    (bytes.get(*at) == Some(&0x0b)).then(|| *at += 1)?;
    Some(value & 0xffff_ffff)
}

/// A relocated field's value: a 4-byte word, or a padded 5-byte LEB,
/// sign-extended from 35 bits when `signed`.
pub fn decode_field(field: &[u8], width: usize, signed: bool) -> Option<i64> {
    match width {
        4 => Some(i64::from(u32::from_le_bytes(field.try_into().ok()?))),
        5 => {
            let value = bald_wasm_room::uleb(field, &mut 0)?;
            Some(if signed && value & (1 << 34) != 0 { (value as i64) - (1 << 35) } else { value as i64 })
        }
        _ => None,
    }
}

/// Data a patch replaces, by (address, size): the room a successor that
/// keeps one of those addresses may fill.
#[derive(Default)]
pub struct DataRoom(Vec<(u64, u64)>);

impl DataRoom {
    pub fn new(mut data: Vec<(u64, u64)>) -> Self {
        data.sort_unstable();
        DataRoom(data)
    }

    /// Whether `len` bytes fit where a datum began at `address`: its
    /// neighbours keep their own places.
    pub fn fits(&self, address: u64, len: u64) -> bool {
        let start = self.0.partition_point(|&(at, _)| at < address);
        self.0[start..].iter().take_while(|&&(at, _)| at == address).any(|&(_, size)| len <= size)
    }
}

pub struct Image<'a> {
    bytes: &'a [u8],
    pub sections: Vec<Section>,
    /// Function imports by (module, name), in index order.
    pub imports: HashMap<(&'a str, &'a str), u32>,
    pub import_count: u32,
    pub types: bald_wasm_types::types::InputTypes,
    /// Each type's parameter count, for a plain function type.
    params: Vec<Option<u32>>,
    pub function_types: Vec<u32>,
    /// Each defined function's body: where its contents (after its size)
    /// start in the file, and how long they are.
    pub bodies: Vec<(usize, usize)>,
    /// Table slots by function index.
    pub table: HashMap<u32, u32>,
    /// The function indices the module exports.
    pub exports: hashbrown::HashSet<u32>,
    /// The table's limits (flags, minimum, maximum), when it has one.
    pub limits: Option<(u8, u32, Option<u32>)>,
    /// The one element segment's base and length.
    pub elements: Option<(u32, u32)>,
    pub globals: HashMap<&'a str, u32>,
    /// Active data segments: address, file offset of their bytes, length.
    segments: Vec<(u64, usize, usize)>,
}

impl<'a> Image<'a> {
    pub fn section(&self, id: u8) -> Option<Section> {
        self.sections.iter().copied().find(|s| s.id == id)
    }

    pub fn is_room(&self, index: usize) -> bool {
        self.sections.get(index).is_some_and(|&s| {
            s.id == 0
                && bald_wasm_room::custom_name(self.bytes, s).is_some_and(|(n, _)| n == bald_wasm_room::NAME.as_bytes())
        })
    }

    /// The bytes `len` long at memory `address`, if an active segment holds them.
    pub fn data(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        self.data_at(address, len).map(|at| &self.bytes[at..at + len])
    }

    /// Where in the file an active segment holds the `len` bytes at memory
    /// `address`.
    pub fn data_at(&self, address: u64, len: usize) -> Option<usize> {
        let index = self.segments.partition_point(|s| s.0 <= address).checked_sub(1)?;
        let (start, at, size) = self.segments[index];
        let offset = usize::try_from(address - start).ok()?;
        (offset.checked_add(len)? <= size).then_some(at + offset)
    }

    /// Whether any active segment initializes a byte of `address..+len`.
    pub fn initializes(&self, address: u64, len: usize) -> bool {
        let end = address.saturating_add(len as u64);
        self.segments.iter().any(|&(start, _, size)| start < end && address < start.saturating_add(size as u64))
    }

    pub fn read(bytes: &'a [u8]) -> Result<Self, String> {
        let sections = bald_wasm_room::sections(bytes).ok_or("the output is not a WebAssembly module")?;
        let mut image = Image {
            bytes,
            sections,
            imports: HashMap::new(),
            import_count: 0,
            types: Default::default(),
            params: Vec::new(),
            function_types: Vec::new(),
            bodies: Vec::new(),
            table: HashMap::new(),
            exports: Default::default(),
            limits: None,
            elements: None,
            globals: HashMap::new(),
            segments: Vec::new(),
        };
        let unreadable = |what: &str| format!("the output's {what} is unreadable");
        for s in image.sections.clone() {
            let payload = &bytes[..s.end];
            let mut at = s.payload;
            match s.id {
                1 => {
                    image.types.read(&bytes[s.payload..s.end]).map_err(|_| unreadable("type section"))?;
                    for _ in 0..u32_at(payload, &mut at).ok_or_else(|| unreadable("types"))? {
                        if payload.get(at) != Some(&0x60) {
                            image.params.push(None);
                            break;
                        }
                        at += 1;
                        let params = u32_at(payload, &mut at).ok_or_else(|| unreadable("types"))?;
                        at += params as usize;
                        let results = u32_at(payload, &mut at).ok_or_else(|| unreadable("types"))?;
                        at += results as usize;
                        image.params.push(Some(params));
                    }
                }
                2 => {
                    for _ in 0..u32_at(payload, &mut at).ok_or_else(|| unreadable("imports"))? {
                        let module = name(payload, &mut at).ok_or_else(|| unreadable("imports"))?;
                        let field = name(payload, &mut at).ok_or_else(|| unreadable("imports"))?;
                        let kind = *payload.get(at).ok_or_else(|| unreadable("imports"))?;
                        at += 1;
                        match kind {
                            0 => {
                                image.imports.insert((module, field), image.import_count);
                                image.import_count += 1;
                                u32_at(payload, &mut at).ok_or_else(|| unreadable("imports"))?;
                            }
                            _ => return Err("the output imports a table, memory, global or tag".into()),
                        }
                    }
                }
                3 => {
                    for _ in 0..u32_at(payload, &mut at).ok_or_else(|| unreadable("functions"))? {
                        image.function_types.push(u32_at(payload, &mut at).ok_or_else(|| unreadable("functions"))?);
                    }
                }
                4 => {
                    if u32_at(payload, &mut at) == Some(1) && payload.get(at) == Some(&0x70) {
                        at += 1;
                        let flags = *payload.get(at).ok_or_else(|| unreadable("table"))?;
                        at += 1;
                        let min = u32_at(payload, &mut at).ok_or_else(|| unreadable("table"))?;
                        let max = if flags & 1 != 0 {
                            Some(u32_at(payload, &mut at).ok_or_else(|| unreadable("table"))?)
                        } else {
                            None
                        };
                        image.limits = Some((flags, min, max));
                    }
                }
                7 => {
                    for _ in 0..u32_at(payload, &mut at).ok_or_else(|| unreadable("exports"))? {
                        name(payload, &mut at).ok_or_else(|| unreadable("exports"))?;
                        let kind = *payload.get(at).ok_or_else(|| unreadable("exports"))?;
                        at += 1;
                        let index = u32_at(payload, &mut at).ok_or_else(|| unreadable("exports"))?;
                        if kind == 0 {
                            image.exports.insert(index);
                        }
                    }
                }
                9 => {
                    let segments = u32_at(payload, &mut at).ok_or_else(|| unreadable("elements"))?;
                    if segments != 1 {
                        image.elements = None;
                    }
                    for _ in 0..segments {
                        if u32_at(payload, &mut at) != Some(0) {
                            return Err("the output's table has elements a patch cannot follow".into());
                        }
                        let base = constant(payload, &mut at).ok_or_else(|| unreadable("elements"))?;
                        let count = u32_at(payload, &mut at).ok_or_else(|| unreadable("elements"))?;
                        if segments == 1 {
                            image.elements = Some((base as u32, count));
                        }
                        for i in 0..count {
                            let function = u32_at(payload, &mut at).ok_or_else(|| unreadable("elements"))?;
                            image.table.entry(function).or_insert(base as u32 + i);
                        }
                    }
                }
                10 => {
                    for _ in 0..u32_at(payload, &mut at).ok_or_else(|| unreadable("code"))? {
                        let len = usize::try_from(uleb(payload, &mut at).ok_or_else(|| unreadable("code"))?)
                            .map_err(|_| unreadable("code"))?;
                        image.bodies.push((at, len));
                        at += len;
                    }
                }
                11 => {
                    for _ in 0..u32_at(payload, &mut at).ok_or_else(|| unreadable("data"))? {
                        let flags = u32_at(payload, &mut at).ok_or_else(|| unreadable("data"))?;
                        let address = match flags {
                            0 => Some(constant(payload, &mut at).ok_or_else(|| unreadable("data"))?),
                            _ => return Err("the output has data segments a patch cannot follow".into()),
                        };
                        let len = usize::try_from(uleb(payload, &mut at).ok_or_else(|| unreadable("data"))?)
                            .map_err(|_| unreadable("data"))?;
                        image.segments.extend(address.map(|address| (address, at, len)));
                        at += len;
                    }
                }
                0 if bald_wasm_room::custom_name(bytes, s).is_some_and(|(n, _)| n == b"name") => {
                    let (_, mut at) = bald_wasm_room::custom_name(bytes, s).ok_or_else(|| unreadable("names"))?;
                    while at < s.end {
                        let id = payload[at];
                        at += 1;
                        let len = usize::try_from(uleb(payload, &mut at).ok_or_else(|| unreadable("names"))?)
                            .map_err(|_| unreadable("names"))?;
                        let end = at + len;
                        if id == 7 {
                            let mut p = at;
                            for _ in 0..u32_at(payload, &mut p).ok_or_else(|| unreadable("names"))? {
                                let index = u32_at(payload, &mut p).ok_or_else(|| unreadable("names"))?;
                                image.globals.insert(name(payload, &mut p).ok_or_else(|| unreadable("names"))?, index);
                            }
                        }
                        at = end;
                    }
                }
                _ => {}
            }
        }
        if image.function_types.len() != image.bodies.len() {
            return Err("the output's functions and bodies disagree".into());
        }
        image.segments.sort_unstable();
        Ok(image)
    }
}

/// Data addresses claimed, as (start, end) by start.
#[derive(Default)]
pub struct Claimed(std::collections::BTreeMap<u64, u64>);

impl Claimed {
    /// Claim `len` bytes at `base` unless another claim overlaps them.
    pub fn claim(&mut self, base: u64, len: u64) -> bool {
        let end = base.saturating_add(len.max(1));
        let before = self.0.range(..end).next_back();
        if before.is_some_and(|(_, &claimed_end)| claimed_end > base) {
            return false;
        }
        self.0.insert(base, end);
        true
    }
}

/// Record `name`'s definition (place, object) unless one is recorded: an
/// input that stays outranks a replaced one, whose definition may go.
pub fn keep_first<'s, T>(
    map: &mut hashbrown::HashMap<&'s str, Option<(T, usize)>>,
    replaced: &hashbrown::HashSet<usize>,
    name: &'s str,
    definition: (T, usize),
) {
    let slot = map.entry(name).or_insert(None);
    if slot.as_ref().is_none_or(|&(_, o)| replaced.contains(&o) && !replaced.contains(&definition.1)) {
        *slot = Some(definition);
    }
}

/// Move the `writes` at or past `end` (where a rewritten section ended,
/// when one was) by `shift`, as the bytes after it moved.
pub fn shifted(writes: &mut [(u64, Vec<u8>)], end: Option<usize>, shift: u64) {
    let Some(end) = end else { return };
    for (at, _) in writes.iter_mut().filter(|(at, _)| *at >= end as u64) {
        *at = at.wrapping_add(shift);
    }
}

/// Record `value` for `key`, or that `key` has no one value.
pub fn unique<K: std::hash::Hash + Eq, V: PartialEq>(map: &mut hashbrown::HashMap<K, Option<V>>, key: K, value: V) {
    map.entry(key).and_modify(|old| *old = old.take().filter(|old| *old == value)).or_insert(Some(value));
}

/// `name`'s place in `map` (functions or data, by name: place and object)
/// where an object not `replaced` defines it: a definition only a replaced
/// object had is gone.
pub fn kept<T: Copy>(
    map: &hashbrown::HashMap<&str, Option<(T, usize)>>,
    replaced: &hashbrown::HashSet<usize>,
    name: &str,
) -> Option<T> {
    map.get(name).copied().flatten().filter(|&(_, o)| !replaced.contains(&o)).map(|(at, _)| at)
}
