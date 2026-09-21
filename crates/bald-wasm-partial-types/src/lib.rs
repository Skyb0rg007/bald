use bald_wasm_binary::Ref;
use bald_wasm_object::object::{Import, Object};
use bald_wasm_values::values::{IndexedValues, ResolutionCache};
use hashbrown::HashMap;
use std::collections::BTreeMap;

pub struct Resolution<'a> {
    pub canonical: bald_wasm_definitions::definitions::Definitions<'a>,
    pub cache: ResolutionCache,
}
impl Resolution<'_> {
    pub fn resolve(&self, objects: &[Object<'_>], r: Ref) -> Ref {
        self.cache.resolve(r, || {
            let s = &objects[r.0].symbols[r.1];
            if s.local() || s.kind == 3 {
                r
            } else {
                self.canonical[s.name]
            }
        })
    }
}
pub struct Plan<'view, 'a> {
    pub live: Vec<(usize, &'view Object<'a>)>,
    pub memory64: bool,
    pub need_table: bool,
    pub table64: bool,
    pub features: BTreeMap<String, u8>,
    pub types: bald_wasm_types::types::Types,
    pub type_maps: Vec<Vec<u32>>,
    pub resolution: Resolution<'a>,
    pub refs: Vec<Ref>,
    pub extra_flags: HashMap<Ref, u32>,
    pub tables: bald_wasm_tables::tables::Tables<'a>,
    pub symbol_ids: IndexedValues<u32>,
    pub functions: Vec<Ref>,
    pub globals: Vec<Ref>,
    pub tags: Vec<Ref>,
    pub imports: Vec<(u8, Import<'a>)>,
    pub counts: [u32; 6],
    pub values: IndexedValues<u32>,
    pub got: HashMap<Ref, u32>,
    pub function_ids: IndexedValues<u32>,
    pub global_ids: IndexedValues<u32>,
    pub tag_ids: IndexedValues<u32>,
    pub data_layout: bald_wasm_segments::segments::Partial,
    pub passive_elements: Vec<(usize, usize, &'view bald_wasm_const_expr::Element)>,
    pub element_ids: HashMap<Ref, u32>,
    pub code_locations: HashMap<Ref, bald_wasm_compress::compress::Location>,
}
