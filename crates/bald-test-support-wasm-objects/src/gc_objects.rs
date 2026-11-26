//! Raw relocatable objects with GC and typed-reference types, built with
//! standard linking metadata and padded relocation fields.

use crate::{blob, cat, name, section, u, vec, write};
use std::path::{Path, PathBuf};

pub const I32: &[u8] = b"\x7f";
pub const STRUCT: &[u8] = b"\x5f\x01\x7f\x00";
pub const ARRAY: &[u8] = b"\x5e\x7f\x01";

/// A signed LEB.
pub fn signed(mut n: i64) -> Vec<u8> {
    let mut out = Vec::new();
    loop {
        let byte = (n & 127) as u8;
        n >>= 7;
        if (n == 0 && byte < 64) || (n == -1 && byte >= 64) {
            out.push(byte);
            return out;
        }
        out.push(byte | 128);
    }
}

/// A nullable (or not) reference to type `index`.
pub fn reference(index: i64, nullable: bool) -> Vec<u8> {
    cat(&[&[if nullable { 0x63 } else { 0x64 }], &signed(index)])
}

pub fn func(params: &[&[u8]], results: &[&[u8]]) -> Vec<u8> {
    cat(&[b"\x60", &vec(params), &vec(results)])
}

/// What a relocation names: a symbol of the object, or a raw index (a type).
#[derive(Clone, Copy)]
pub enum Target<'a> {
    Symbol(&'a str),
    Index(u32),
}

/// A function body and its code relocations: (kind, offset, target, addend).
#[derive(Clone)]
pub struct Body<'a> {
    pub data: Vec<u8>,
    pub relocs: Vec<(u8, usize, Target<'a>, Option<i64>)>,
}

impl<'a> Body<'a> {
    /// A body without locals.
    pub fn new() -> Self {
        Self::with_locals(b"\0")
    }

    pub fn with_locals(locals: &[u8]) -> Self {
        Body { data: locals.to_vec(), relocs: Vec::new() }
    }

    pub fn op(mut self, bytes: &[u8]) -> Self {
        self.data.extend_from_slice(bytes);
        self
    }

    /// A five-byte LEB field holding `value`, relocated by `kind` against
    /// `target`.
    pub fn index(mut self, kind: u8, target: Target<'a>, value: u32) -> Self {
        self.relocs.push((kind, self.data.len(), target, None));
        self.data.extend((0..5).map(|i| ((value >> (7 * i)) & 127) as u8 | if i < 4 { 128 } else { 0 }));
        self
    }

    /// A padded type-index field for type `index`.
    pub fn ty(self, index: u32) -> Self {
        self.index(6, Target::Index(index), index)
    }

    /// A padded field relocated by `kind` against `symbol`.
    pub fn sym(self, kind: u8, symbol: &'a str) -> Self {
        self.index(kind, Target::Symbol(symbol), 0)
    }

    /// A relocation of `kind` against `symbol` with `addend` at the end of
    /// the body.
    pub fn reloc(mut self, kind: u8, symbol: &'a str, addend: i64) -> Self {
        self.relocs.push((kind, self.data.len(), Target::Symbol(symbol), Some(addend)));
        self
    }

    pub fn end(self) -> Self {
        self.op(b"\x0b")
    }

    pub fn data_index(self, index: u32) -> Self {
        self.op(&u(index))
    }
}

impl Default for Body<'_> {
    fn default() -> Self {
        Self::new()
    }
}

/// An object's contents: function imports (symbol, type), defined
/// functions (symbol, type, body), globals (symbol, type, initializer),
/// global imports (symbol, type), tables (symbol, type), constructors,
/// passive and active data segments, element segments and `offsets`
/// custom-section fields relocated as function offsets (symbol, addend).
/// `modern` adds the GC and typed-reference features, `memory64` the
/// 64-bit memory.
pub struct GcObject<'a> {
    pub types: Vec<Vec<u8>>,
    pub functions: Vec<(&'a str, u32, Body<'a>)>,
    pub imports: Vec<(&'a str, u32)>,
    pub globals: Vec<(&'a str, Vec<u8>, Vec<u8>)>,
    pub global_imports: Vec<(&'a str, Vec<u8>)>,
    pub tables: Vec<(&'a str, Vec<u8>)>,
    pub constructors: Vec<&'a str>,
    pub data: Vec<Vec<u8>>,
    pub active_data: Vec<Vec<u8>>,
    pub elements: Vec<Vec<u8>>,
    pub offsets: Vec<(&'a str, i64)>,
    pub modern: bool,
    pub memory64: bool,
}

impl Default for GcObject<'_> {
    fn default() -> Self {
        GcObject {
            types: Vec::new(),
            functions: Vec::new(),
            imports: Vec::new(),
            globals: Vec::new(),
            global_imports: Vec::new(),
            tables: Vec::new(),
            constructors: Vec::new(),
            data: Vec::new(),
            active_data: Vec::new(),
            elements: Vec::new(),
            offsets: Vec::new(),
            modern: true,
            memory64: false,
        }
    }
}

/// Writes `spec` as `dir/label.o`.
pub fn gc_object(dir: &Path, label: &str, spec: &GcObject) -> PathBuf {
    let wide = spec.memory64;
    let segments = spec.data.len() + spec.active_data.len();
    let mut parts = vec![(1, vec(&spec.types))];
    let mut imports: Vec<Vec<u8>> =
        spec.imports.iter().map(|(n, t)| cat(&[&name("env"), &name(n), b"\0", &u(*t)])).collect();
    imports.extend(spec.global_imports.iter().map(|(n, t)| cat(&[&name("env"), &name(n), b"\x03", t])));
    if segments > 0 {
        imports.push(cat(&[&name("env"), &name("__linear_memory"), &[2, if wide { 4 } else { 0 }, 0]]));
    }
    if !imports.is_empty() {
        parts.push((2, vec(&imports)));
    }
    if !spec.functions.is_empty() {
        parts.push((3, vec(&spec.functions.iter().map(|f| u(f.1)).collect::<Vec<_>>())));
    }
    if !spec.tables.is_empty() {
        parts.push((4, vec(&spec.tables.iter().map(|t| t.1.clone()).collect::<Vec<_>>())));
    }
    if !spec.globals.is_empty() {
        parts.push((6, vec(&spec.globals.iter().map(|g| cat(&[&g.1, &g.2])).collect::<Vec<_>>())));
    }
    let mut symbols = Vec::new();
    let mut names = Vec::new();
    for (i, (n, _)) in spec.imports.iter().enumerate() {
        names.push(*n);
        symbols.push(cat(&[b"\0", &u(0x10), &u(i as u32)]));
    }
    for (i, (n, _, _)) in spec.functions.iter().enumerate() {
        names.push(*n);
        symbols.push(cat(&[b"\0\0", &u((spec.imports.len() + i) as u32), &name(n)]));
    }
    for (i, (n, _)) in spec.global_imports.iter().enumerate() {
        names.push(*n);
        symbols.push(cat(&[b"\x02", &u(0x10), &u(i as u32)]));
    }
    for (i, (n, _, _)) in spec.globals.iter().enumerate() {
        names.push(*n);
        symbols.push(cat(&[b"\x02\0", &u((spec.global_imports.len() + i) as u32), &name(n)]));
    }
    for (i, (n, _)) in spec.tables.iter().enumerate() {
        names.push(*n);
        symbols.push(cat(&[b"\x05\0", &u(i as u32), &name(n)]));
    }
    let symbol = |n: &str| names.iter().position(|s| *s == n).unwrap() as u32;
    if !spec.elements.is_empty() {
        parts.push((9, vec(&spec.elements)));
    }
    if segments > 0 {
        parts.push((12, u(segments as u32)));
    }
    let code_section = parts.len() as u32;
    let mut code = u(spec.functions.len() as u32);
    let mut relocations = Vec::new();
    for (_, _, body) in &spec.functions {
        code.extend(u(body.data.len() as u32));
        let offset = code.len();
        for &(kind, pos, target, addend) in &body.relocs {
            let index = match target {
                Target::Symbol(n) => symbol(n),
                Target::Index(index) => index,
            };
            let addend = addend.map(signed).unwrap_or_default();
            relocations.push(cat(&[&[kind], &u((offset + pos) as u32), &u(index), &addend]));
        }
        code.extend_from_slice(&body.data);
    }
    if !spec.functions.is_empty() {
        parts.push((10, code));
    }
    if segments > 0 {
        let head: &[u8] = if wide { b"\0\x42\0\x0b" } else { b"\0\x41\0\x0b" };
        let mut entries: Vec<_> = spec.data.iter().map(|d| cat(&[b"\x01", &blob(d)])).collect();
        entries.extend(spec.active_data.iter().map(|d| cat(&[head, &blob(d)])));
        parts.push((11, vec(&entries)));
    }
    let mut metadata = cat(&[&name("linking"), b"\x02", &section(8, &vec(&symbols))]);
    if segments > 0 {
        let info = cat(&[&name(".rodata.literal"), b"\0\x04"]);
        metadata.extend(section(5, &vec(&vec![info; segments])));
    }
    if !spec.constructors.is_empty() {
        let entries: Vec<_> = spec.constructors.iter().map(|n| cat(&[&u(100), &u(symbol(n))])).collect();
        metadata.extend(section(6, &vec(&entries)));
    }
    parts.push((0, metadata));
    if !spec.offsets.is_empty() {
        let (width, kind) = if wide { (8, 22) } else { (4, 8) };
        let offset_section = parts.len() as u32;
        parts.push((0, cat(&[&name("offsets"), &vec![0; width * spec.offsets.len()]])));
        let records: Vec<_> = spec
            .offsets
            .iter()
            .enumerate()
            .map(|(i, (n, addend))| cat(&[&[kind], &u((width * i) as u32), &u(symbol(n)), &signed(*addend)]))
            .collect();
        parts.push((0, cat(&[&name("reloc.offsets"), &u(offset_section), &vec(&records)])));
    }
    if !relocations.is_empty() {
        parts.push((0, cat(&[&name("reloc.CODE"), &u(code_section), &vec(&relocations)])));
    }
    let mut features = if spec.modern { vec!["gc", "reference-types", "typed-function-references"] } else { vec![] };
    features.extend(["atomics", "bulk-memory"]);
    if wide {
        features.push("memory64");
    }
    let features: Vec<_> = features.iter().map(|f| cat(&[b"+", &name(f)])).collect();
    parts.push((0, cat(&[&name("target_features"), &vec(&features)])));
    let path = dir.join(format!("{label}.o"));
    write(&path, &parts);
    path
}
