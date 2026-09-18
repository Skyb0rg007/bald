use serde::Serialize;
use std::{collections::BTreeMap, path::Path};
/// Raw LLVM symbol attributes retain weak, common, visibility and COMDAT
/// distinctions until the target's resolver interprets them.
pub struct ModuleMetadata<Name = Vec<u8>> {
    /// The versioned reader guarantees LLVM InputFile's exact symbol order.
    pub worker_symbols_ordered: bool,
    pub triple: Vec<u8>,
    pub linker_options: Vec<u8>,
    pub symbols: Vec<(Name, u32)>,
}

impl<Name> ModuleMetadata<Name> {
    pub fn map_names<T>(self, mut convert: impl FnMut(Name) -> T) -> ModuleMetadata<T> {
        ModuleMetadata {
            worker_symbols_ordered: self.worker_symbols_ordered,
            triple: self.triple,
            linker_options: self.linker_options,
            symbols: self
                .symbols
                .into_iter()
                .map(|(name, flags)| (convert(name), flags))
                .collect(),
        }
    }
}

/// Compiler scheduling and persistent per-module object reuse.
#[derive(Clone, Copy)]
pub struct CompileOptions<'a> {
    pub threads: usize,
    pub cache_dir: Option<&'a Path>,
    pub backend: &'a [String],
}

pub struct Module<'a> {
    pub identifier: &'a str,
    pub bytes: &'a [u8],
    /// Bits: prevailing, visible, final, linker-redefined, dynamically exported.
    pub resolutions: Resolutions,
}

#[derive(Serialize)]
#[serde(untagged)]
pub enum Resolutions {
    Named(BTreeMap<String, u8>),
    Ordered(Vec<u8>),
    // One base32hex digit per five-bit resolution, in InputFile symbol order.
    // Unlike a JSON integer array, decoding needs no per-symbol JSON values.
    Packed(String),
}
impl Resolutions {
    pub fn insert(&mut self, name: &str, bits: u8) {
        match self {
            Self::Named(map) => {
                map.insert(name.to_owned(), bits);
            }
            Self::Ordered(values) => values.push(bits),
            Self::Packed(values) => {
                // Keep invalid input invalid for the worker's normal diagnostic.
                values.push(
                    b"0123456789ABCDEFGHIJKLMNOPQRSTUV"
                        .get(usize::from(bits))
                        .copied()
                        .unwrap_or(b'?') as char,
                );
            }
        }
    }
}
