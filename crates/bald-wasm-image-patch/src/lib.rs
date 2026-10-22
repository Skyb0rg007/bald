#![forbid(unsafe_code)]
use anyhow::Result;
use bald_wasm_compress::compress::locations::Locations;
use bald_wasm_object::object::Chunk;
type Ref = (usize, usize);
/// Concrete image relocation state shared by section and code emitters.
/// Keeping the resolver closures here gives the generic patch loop one
/// compilation owner without indirect calls in the relocation path.
pub struct Context<'ctx, 'a> {
    pub opts: &'ctx bald_wasm_options::Options,
    pub objects: &'ctx [bald_wasm_object::object::Object<'a>],
    pub type_maps: &'ctx [Vec<u32>],
    pub custom_offsets: &'ctx hashbrown::HashMap<(usize, usize), u32>,
    pub call_imports: &'ctx hashbrown::HashMap<(usize, usize), u32>,
    pub values: &'ctx bald_wasm_values::values::SymbolValues,
    pub dynamic_got: &'ctx std::collections::BTreeMap<(usize, usize), u32>,
    pub got: &'ctx std::collections::BTreeMap<(usize, usize), u32>,
    pub table_ids: &'ctx bald_wasm_values::values::TableIndices,
    pub custom_strings: &'ctx bald_wasm_strings::strings::Strings,
    pub strings: &'ctx bald_wasm_strings::strings::Strings,
    pub address_limit: u64,
    pub tls_base: u64,
    pub tls_debug: bool,
    pub data_addrs: &'ctx bald_ragged_table::RaggedTable<Option<u64>>,
    pub function_ids: &'ctx bald_ragged_table::RaggedTable<Option<u32>>,
    pub defs: &'ctx bald_wasm_definitions::definitions::Definitions<'a>,
    pub resolution_cache: &'ctx bald_wasm_values::values::FrozenResolution,
    pub weak_start: u32,
    /// The end of the stubs of missing functions that have no table
    /// slot (see bald-wasm-image-layout).
    pub weak_end: u32,
    pub signature_stub_ids: &'ctx hashbrown::HashSet<u64>,
    pub synthetic_global_indices: &'ctx hashbrown::HashMap<String, u64>,
}
impl Context<'_, '_> {
    pub fn resolve(&self, r: (usize, usize)) -> (usize, usize) {
        self.resolution_cache.resolve(r, || {
            bald_wasm_resolution::link::resolve(self.objects, self.defs, r)
        })
    }
    pub fn function_value(&self, r: Ref) -> Option<u64> {
        self.call_imports
            .get(&r)
            .map(|&i| u64::from(i))
            .or_else(|| self.values.get(&r).copied())
    }
    pub fn is_stub(&self, value: u64) -> bool {
        (u64::from(self.weak_start)..u64::from(self.weak_end)).contains(&value)
            || self.signature_stub_ids.contains(&value)
    }
    fn patcher(
        &self,
    ) -> bald_wasm_patch::Patcher<'_, '_, impl Fn(Ref) -> Ref + '_, impl Fn(u64) -> bool + '_> {
        bald_wasm_patch::Patcher {
            opts: self.opts,
            objects: self.objects,
            type_maps: self.type_maps,
            custom_offsets: self.custom_offsets,
            values: self.values,
            call_imports: self.call_imports,
            dynamic_got: self.dynamic_got,
            got: self.got,
            table_ids: self.table_ids,
            custom_strings: self.custom_strings,
            strings: self.strings,
            address_limit: self.address_limit,
            tls_base: self.tls_base,
            tls_debug: self.tls_debug,
            data_addrs: self.data_addrs,
            function_ids: self.function_ids,
            synthetic_global_indices: self.synthetic_global_indices,
            resolve: |r| self.resolve(r),
            is_stub: |v| self.is_stub(v),
        }
    }
    pub fn patch(
        &self,
        oi: usize,
        c: &Chunk<'_>,
        data_index: Option<usize>,
        tombstone: Option<u64>,
        code_offsets: &Locations,
    ) -> Result<Vec<u8>> {
        self.patcher()
            .patch(oi, c, data_index, tombstone, code_offsets)
    }
    pub fn in_place(
        &self,
        oi: usize,
        c: &Chunk<'_>,
        data_index: Option<usize>,
        tombstone: Option<u64>,
        code_offsets: &Locations,
        bytes: &mut [u8],
    ) -> Result<()> {
        self.patcher()
            .in_place(oi, c, data_index, tombstone, code_offsets, bytes)
    }
}
