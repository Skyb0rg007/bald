#![forbid(unsafe_code)]
use bald_wasm_options::Options;
use std::collections::{BTreeMap, BTreeSet};

pub type Ref = (usize, usize);
// Input bytes and generated spellings are retained for the entire link.
// The selection table and symbol records share those immutable names.
use bald_wasm_definitions::definitions::Definitions;

use bald_wasm_inputs::inputs::ArchivePool;
pub struct LiveInputs<'ctx, 'a> {
    pub active: Vec<bool>,
    pub archive_pool: Option<ArchivePool>,
    pub definition_stubs: hashbrown::HashSet<(usize, usize)>,
    pub defs: Definitions<'a>,
    pub diagnostics: &'ctx bald_args_diagnostics::Diagnostics,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub opts: &'ctx Options,
    pub roots: Vec<String>,
    pub storage: &'a bald_input_storage::LinkStorage,
    pub suppressed_exports: hashbrown::HashSet<String>,
    pub timer: &'ctx mut bald_timing::Timer,
}
pub struct Live<'a> {
    pub linker_names: BTreeSet<String>,
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub constructors: Vec<(u32, (usize, usize))>,
    pub defs: Definitions<'a>,
    pub dtors: Option<(usize, usize)>,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub live_code: bald_wasm_values::reachable::Reachable,
    pub live_data: bald_wasm_values::reachable::Reachable,
    pub live_globals: BTreeSet<(usize, usize)>,
    pub live_symbols: bald_wasm_values::reachable::Reachable,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub memory64: bool,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub pointer_type: u8,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub runtime_exports: BTreeSet<String>,
    pub section_bounds: hashbrown::HashMap<String, &'a str>,
    pub signature_stubs: hashbrown::HashSet<(usize, usize)>,
    pub synthetic_object: usize,
    pub table64: bool,
    pub tls_type: u32,
    pub type_maps: Vec<Vec<u32>>,
    pub types: bald_wasm_types::types::Types,
    pub void_type: u32,
    pub want_ctors: bool,
}

pub struct Prepared<'ctx, 'a> {
    pub linker_names: BTreeSet<String>,
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub defs: Definitions<'a>,
    pub dtors: Option<(usize, usize)>,
    pub exports: BTreeMap<String, (usize, usize)>,
    pub libraries: Vec<bald_wasm_dso::dso::Library>,
    pub memory64: bool,
    pub objects: Vec<bald_wasm_object::object::Object<'a>>,
    pub pointer_type: u8,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub runtime_exports: BTreeSet<String>,
    pub section_bounds: hashbrown::HashMap<String, &'a str>,
    pub signature_stubs: hashbrown::HashSet<(usize, usize)>,
    pub synthetic_object: usize,
    pub table64: bool,
    pub want_ctors: bool,
    pub queue: Vec<(usize, usize)>,
    pub opts: &'ctx bald_wasm_options::Options,
    pub timer: &'ctx mut bald_timing::Timer,
}
