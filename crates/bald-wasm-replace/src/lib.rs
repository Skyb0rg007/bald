//! A re-placing WebAssembly patch: relink an `--incremental` image whose
//! codegen units rustc repartitioned, keeping every function where it was.
//!
//! rustc moves functions between codegen units as an edit changes their
//! sizes, renaming the units, so a byte-identical patch rewrites most of the
//! module. This patch keeps each function's index and body slot by its
//! name: a moved function whose bytes are what its slot holds is left
//! alone, a changed one is written into its slot, or, if it outgrew it,
//! appended with its slot calling it; a new one is appended. Data keeps its
//! address by name, or, for rustc's renumbered read-only constants, by its
//! bytes. The module behaves as a full link of the same objects but for
//! indices and placements a program cannot observe; see
//! `crates/bald-wasm/README.md`, "Re-placing patches".
mod dwarf;

use bald_wasm_object::object::{Object, Reloc};
use bald_wasm_replace_image::Image;
use bald_wasm_replace_state::State;
use hashbrown::{HashMap, HashSet};

/// What the patch writes: (file offset, bytes), and the output's new size.
pub struct Plan {
    pub writes: Vec<(u64, Vec<u8>)>,
    pub size: u64,
    pub state: State,
}

fn decode(field: &[u8], kind: u8) -> Option<i64> {
    match Reloc::width_for(kind) {
        4 => Some(i64::from(u32::from_le_bytes(field.try_into().ok()?))),
        5 => {
            let mut at = 0;
            let value = bald_wasm_replace_image::uleb(field, &mut at)?;
            let signed = matches!(kind, 1 | 4 | 11 | 12);
            Some(if signed && value & (1 << 34) != 0 { (value as i64) - (1 << 35) } else { value as i64 })
        }
        _ => None,
    }
}

/// A slot's body: `bytes` with `nop`s before its closing `end` to `span`.
fn padded(bytes: &[u8], span: usize) -> Option<Vec<u8>> {
    let (head, end) = bytes.split_at(bytes.len().checked_sub(1)?);
    (end == [0x0b] && bytes.len() <= span).then(|| {
        let mut body = vec![0x01; span];
        body[..head.len()].copy_from_slice(head);
        body[span - 1] = 0x0b;
        body
    })
}

/// Where the inputs a patch replaces had their functions and data, and the
/// names the whole link defines.
struct Old<'s> {
    /// Global functions by name: the first live definition, for references.
    /// Definitions of one name are one item (rustc's generics in a unit and
    /// an upstream rlib alike), so any is the one a call means.
    functions: HashMap<&'s str, Option<(u32, usize)>>,
    data: HashMap<&'s str, Option<(u64, usize)>>,
    /// The replaced inputs' own global definitions, which their successors'
    /// take the places of.
    owned: HashMap<&'s str, u32>,
    owned_data: HashMap<&'s str, u64>,
    /// Local functions of the replaced inputs, by name.
    locals: HashMap<&'s str, Option<u32>>,
    /// Read-only constants of the replaced inputs, by their bytes.
    constants: HashMap<&'s [u8], u64>,
    replaced: HashSet<usize>,
}

fn unique<K: std::hash::Hash + Eq, V: PartialEq>(map: &mut HashMap<K, Option<V>>, key: K, value: V) {
    map.entry(key).and_modify(|old| *old = old.take().filter(|old| *old == value)).or_insert(Some(value));
}

impl<'s> Old<'s> {
    fn of(state: &'s State, replaced: &HashSet<&str>, image: &Image<'s>) -> Self {
        let mut old = Old {
            functions: HashMap::new(),
            data: HashMap::new(),
            owned: HashMap::new(),
            owned_data: HashMap::new(),
            locals: HashMap::new(),
            constants: HashMap::new(),
            replaced: HashSet::new(),
        };
        for (o, object) in state.objects.iter().enumerate() {
            let replacing = replaced.contains(object.name.as_str());
            if replacing {
                old.replaced.insert(o);
            }
            for f in &object.functions {
                if !f.local {
                    old.functions.entry(f.name.as_str()).or_insert(Some((f.body, o)));
                    if replacing {
                        old.owned.entry(f.name.as_str()).or_insert(f.body);
                    }
                } else if replacing {
                    unique(&mut old.locals, f.name.as_str(), f.body);
                }
            }
            for d in &object.data {
                if !d.local {
                    old.data.entry(d.name.as_str()).or_insert(Some((d.address, o)));
                    if replacing {
                        old.owned_data.entry(d.name.as_str()).or_insert(d.address);
                    }
                } else if replacing && d.read_only {
                    let len = usize::try_from(d.size).unwrap_or(usize::MAX);
                    if let Some(bytes) = image.data(d.address, len).filter(|_| len > 0) {
                        old.constants.entry(bytes).or_insert(d.address);
                    }
                }
            }
        }
        old
    }
}

/// One input the patch places: its functions' body ordinals and its data
/// segments' addresses, as found so far.
struct Placing<'a> {
    object: Object<'a>,
    bodies: Vec<Option<u32>>,
    segments: Vec<Option<u64>>,
    /// Bodies whose bytes are what their slots hold.
    same: Vec<bool>,
}

struct Resolver<'i, 'a> {
    image: &'i Image<'a>,
    old: &'i Old<'a>,
    types: HashMap<(usize, u32), u32>,
    /// What the placed inputs define globally, once placed: these win over
    /// the old definitions, which are theirs if anyone's.
    functions: HashMap<String, u32>,
    data: HashMap<String, u64>,
    /// Types and table entries the patch adds, in order.
    new_types: Vec<Vec<u8>>,
    new_table: Vec<u32>,
}

impl Resolver<'_, '_> {
    /// The output type of `object`'s type `ty`: one the image has, or a new
    /// one after them.
    fn type_index(&mut self, object: &Object<'_>, ty: u32) -> Result<u32, String> {
        let types = &self.image.types;
        if let Some(t) = (0..types.len() as u32).find(|&t| object.type_info.equivalent(ty, types, t)) {
            return Ok(t);
        }
        let shape = object.type_info.plain(ty).ok_or("a function needs a new type of a kind not re-placed")?;
        let at = match self.new_types.iter().position(|s| s.as_slice() == shape) {
            Some(at) => at,
            None => {
                self.new_types.push(shape.to_vec());
                self.new_types.len() - 1
            }
        };
        Ok((self.image.types.len() + at) as u32)
    }

    /// Function `index`'s table slot: the one it has, or a new one after the
    /// element segment's.
    fn table_slot(&mut self, index: u32) -> Result<u32, String> {
        if let Some(&slot) = self.image.table.get(&index) {
            return Ok(slot);
        }
        // A module with no table gets one, its index 0 null as wasm-ld leaves it.
        let (base, count) = match (self.image.elements, self.image.limits) {
            (Some(elements), _) => elements,
            (None, None) => (1, 0),
            (None, Some((_, min, _))) if min <= 1 => (1, 0),
            (None, Some(_)) => return Err("the table has no one element segment to grow".into()),
        };
        let at = match self.new_table.iter().position(|&f| f == index) {
            Some(at) => at,
            None => {
                self.new_table.push(index);
                self.new_table.len() - 1
            }
        };
        Ok(base + count + at as u32)
    }
}

impl Resolver<'_, '_> {
    /// The output value of relocation `r` in `placing`, or why there is none.
    fn value(&mut self, oi: usize, placing: &Placing<'_>, r: &Reloc) -> Result<u64, String> {
        let object = &placing.object;
        let imports = self.image.import_count;
        let symbol = || object.symbols.get(r.index()).ok_or_else(|| String::from("a relocation names no symbol"));
        let function = |s: &bald_wasm_object::object::Symbol<'_>| -> Result<u32, String> {
            let index = s.index as usize;
            if s.undefined() {
                if let Some(import) = object.imports.get(index)
                    && let Some(&at) = self.image.imports.get(&(import.module, import.name))
                {
                    return Ok(at);
                }
                if let Some(&body) = self.functions.get(s.name) {
                    return Ok(imports + body);
                }
                return match self.old.functions.get(s.name) {
                    Some(Some((body, _))) => Ok(imports + body),
                    _ => Err(format!("{} is not a function the link has", s.name)),
                };
            }
            let ci = index.checked_sub(object.imports.len()).ok_or("an import is defined")?;
            placing
                .bodies
                .get(ci)
                .copied()
                .flatten()
                .map(|b| imports + b)
                .ok_or_else(|| format!("{} has no place yet", s.name))
        };
        let address = |s: &bald_wasm_object::object::Symbol<'_>| -> Result<u64, String> {
            if s.undefined() {
                if let Some(&address) = self.data.get(s.name) {
                    return Ok(address);
                }
                return match self.old.data.get(s.name) {
                    Some(Some((address, _))) => Ok(*address),
                    _ => Err(format!("{} is not data the link has", s.name)),
                };
            }
            let base = placing.segments.get(s.index as usize).copied().flatten();
            base.map(|b| b + s.offset).ok_or_else(|| format!("{} has no address yet", s.name))
        };
        match r.kind {
            0 => Ok(u64::from(function(symbol()?)?)),
            1 | 2 => {
                let index = function(symbol()?)?;
                Ok(u64::from(self.table_slot(index)?))
            }
            3..=5 => Ok(address(symbol()?)?.wrapping_add_signed(r.addend) & 0xffff_ffff),
            6 => {
                let key = (oi, r.index);
                if let Some(&t) = self.types.get(&key) {
                    return Ok(u64::from(t));
                }
                let found = self.type_index(object, r.index)?;
                self.types.insert(key, found);
                Ok(u64::from(found))
            }
            7 => {
                let s = symbol()?;
                self.image
                    .globals
                    .get(s.name)
                    .map(|&g| u64::from(g))
                    .ok_or_else(|| format!("{} is not a global the link has", s.name))
            }
            20 if symbol()?.name == "__indirect_function_table" => Ok(0),
            kind => Err(format!("relocation kind {kind} is not re-placed")),
        }
    }
}

pub mod plan;
