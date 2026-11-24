//! The output a re-placing patch starts from: where its sections, bodies,
//! table entries and data are.
pub mod append;
pub mod edit;
pub mod filler;
pub mod strings;

use bald_wasm_room::Section;
use hashbrown::HashMap;

pub fn uleb(bytes: &[u8], at: &mut usize) -> Option<u64> {
    let (mut value, mut shift) = (0u64, 0);
    loop {
        let byte = *bytes.get(*at)?;
        *at += 1;
        value |= u64::from(byte & 0x7f).checked_shl(shift)?;
        if byte & 0x80 == 0 {
            return Some(value);
        }
        shift += 7;
        if shift > 63 {
            return None;
        }
    }
}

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

pub struct Image<'a> {
    pub bytes: &'a [u8],
    pub sections: Vec<Section>,
    /// Function imports by (module, name), in index order.
    pub imports: HashMap<(&'a str, &'a str), u32>,
    pub import_count: u32,
    pub types: bald_wasm_types::types::InputTypes,
    /// Each type's parameter count, for a plain function type.
    pub params: Vec<Option<u32>>,
    /// Each defined function's type.
    pub function_types: Vec<u32>,
    /// Each defined function's body: where its contents (after its size)
    /// start in the file, and how long they are.
    pub bodies: Vec<(usize, usize)>,
    /// Table slots by function index.
    pub table: HashMap<u32, u32>,
    /// The table's limits (flags, minimum, maximum), when it has one.
    pub limits: Option<(u8, u32, Option<u32>)>,
    /// The one element segment's base and length.
    pub elements: Option<(u32, u32)>,
    pub globals: HashMap<&'a str, u32>,
    /// Active data segments: address, file offset of their bytes, length.
    pub segments: Vec<(u64, usize, usize)>,
}

impl<'a> Image<'a> {
    pub fn section(&self, id: u8) -> Option<Section> {
        self.sections.iter().copied().find(|s| s.id == id)
    }

    /// Whether the section at `index` is a room section.
    pub fn is_room(&self, index: usize) -> bool {
        self.sections.get(index).is_some_and(|&s| {
            s.id == 0
                && bald_wasm_room::custom_name(self.bytes, s).is_some_and(|(n, _)| n == bald_wasm_room::NAME.as_bytes())
        })
    }

    /// The bytes `len` long at memory `address`, if an active segment holds them.
    pub fn data(&self, address: u64, len: usize) -> Option<&'a [u8]> {
        let index = self.segments.partition_point(|s| s.0 <= address).checked_sub(1)?;
        let (start, at, size) = self.segments[index];
        let offset = usize::try_from(address - start).ok()?;
        (offset + len <= size).then(|| &self.bytes[at + offset..at + offset + len])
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
