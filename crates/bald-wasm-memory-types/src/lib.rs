#![forbid(unsafe_code)]
use bald_ragged_table::RaggedTable;
use bald_wasm_definitions::definitions::Definitions;
use bald_wasm_inputs::inputs::ArchivePool;
use bald_wasm_object::object::{Import, Object};
use bald_wasm_options::Options;
use std::collections::{BTreeMap, BTreeSet};

pub struct MemoryInputs<'ctx, 'a> {
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub defs: Definitions<'a>,
    pub global_imports: Vec<Import<'a>>,
    pub imports: Vec<(Import<'a>, u32)>,
    /// Whether the module has `__wasm_init_tls`.
    pub init_tls: bool,
    pub live_code: bald_wasm_values::reachable::Reachable,
    pub live_data: bald_wasm_values::reachable::Reachable,
    pub live_globals: BTreeSet<(usize, usize)>,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub memory64: bool,
    pub objects: &'ctx Vec<Object<'a>>,
    pub opts: &'ctx Options,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub section_bounds: hashbrown::HashMap<String, &'a str>,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_globals: Vec<(bald_wasm_options::SyntheticGlobal, bool)>,
    pub synthetic_object: usize,
    pub tag_imports: Vec<(Import<'a>, u32)>,
    pub values: bald_wasm_values::values::SymbolValues,
    pub weak_functions: Vec<bald_wasm_object::object::Stub>,
}

/// State carried from memory placement through value assignment into image layout.
pub struct MemoryState<'ctx, 'a> {
    pub active: Vec<bool>,
    pub address_limit: u64,
    pub archive_pool: Option<ArchivePool>,
    pub commons: BTreeMap<(usize, usize), (u64, u64)>,
    pub data: Vec<(usize, usize)>,
    pub data_addrs: RaggedTable<Option<u64>>,
    pub data_end: u64,
    pub defs: Definitions<'a>,
    pub element_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub function_ids: RaggedTable<Option<u32>>,
    pub functions: Vec<(usize, usize)>,
    pub global_imports: Vec<Import<'a>>,
    pub imports: Vec<(Import<'a>, u32)>,
    pub init_flag: u64,
    pub initial: u64,
    pub live_globals: Vec<(usize, usize)>,
    pub live_tags: BTreeSet<(usize, usize)>,
    pub maximum: Option<u64>,
    pub memory64: bool,
    pub passive_data: Vec<(usize, usize)>,
    pub passive_elements: Vec<(usize, usize, &'ctx bald_wasm_const_expr::Element)>,
    pub passive_ids: hashbrown::HashMap<(usize, usize), u32>,
    pub resolution_cache: bald_wasm_values::values::ResolutionCache,
    pub retained_dwarf: Vec<bool>,
    pub stack_top: u64,
    pub strings: bald_wasm_strings::strings::Strings,
    pub symbols: Vec<(usize, usize)>,
    pub synthetic_globals: Vec<(bald_wasm_options::SyntheticGlobal, bool)>,
    pub synthetic_object: usize,
    pub tag_imports: Vec<(Import<'a>, u32)>,
    pub tls_alignment: u32,
    pub tls_base: u64,
    pub tls_size: u64,
    pub values: bald_wasm_values::values::SymbolValues,
    pub weak_functions: Vec<bald_wasm_object::object::Stub>,
}

/// Memory state after assigning synthetic function and symbol values.
pub struct Memory<'ctx, 'a> {
    pub memory: MemoryState<'ctx, 'a>,
    pub ctors_id: u32,
    pub tls_id: Option<u32>,
    pub weak_start: u32,
}

/// Placed memory and the inputs needed to assign its symbol values.
pub struct LaidOut<'ctx, 'a> {
    pub memory: MemoryState<'ctx, 'a>,
    pub init_tls: bool,
    pub opts: &'ctx bald_wasm_options::Options,
    pub objects: &'ctx Vec<bald_wasm_object::object::Object<'a>>,
    pub section_bounds: hashbrown::HashMap<String, &'a str>,
    pub data_start: u64,
    pub stack_bottom: u64,
    pub heap_base: u64,
}
