#![forbid(unsafe_code)]

use anyhow::{Context, Result, bail, ensure};
use bald_input_archive::display_name as member;
use bald_wasm_compress::compress::locations::Locations;
use bald_wasm_object::object::Chunk;
type Ref = (usize, usize);
/// Data fields whose function offsets must follow the finalized synthetic prefix.
pub type FunctionOffsets = Vec<(usize, usize, bald_wasm_object::object::Reloc)>;
struct Destination<'a> {
    bytes: &'a mut [u8],
    offsets: Option<&'a mut FunctionOffsets>,
}
/// Concrete image relocation state shared by section and code emitters.
/// Resolution and stub tests are direct methods, so the relocation path
/// makes no indirect calls.
pub struct Patcher<'ctx, 'a> {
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
    /// Whether debug info locates TLS variables relative to __tls_base: as
    /// in wasm-ld, whenever the output has TLS data, except in PIC output
    /// without shared memory.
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
    /// Output indices of the linker's synthetic (or, for PIC, imported)
    /// globals, by name.
    pub synthetic_global_indices: &'ctx hashbrown::HashMap<String, u64>,
}
/// The tombstone wasm-ld writes for relocations against dead symbols in the
/// custom section `name`; 0 means the relocation's addend is used instead.
/// -1 would end a .debug_ranges/.debug_loc list, so those use -2.
pub fn tombstone(name: &str) -> u64 {
    if name == ".debug_ranges" || name == ".debug_loc" {
        u64::MAX - 1
    } else if name.starts_with(".debug_") || name.starts_with("llvm.func_attr.") {
        u64::MAX
    } else {
        0
    }
}
/// wasm-ld writes 32-bit fields as the low half of the computed value.
fn truncate(width: usize, value: u64) -> u64 {
    if width <= 5 { value & u64::from(u32::MAX) } else { value }
}
impl Patcher<'_, '_> {
    pub fn resolve(&self, r: Ref) -> Ref {
        self.resolution_cache.resolve(r, || bald_wasm_resolution::link::resolve(self.objects, self.defs, r))
    }
    pub fn function_value(&self, r: Ref) -> Option<u64> {
        self.call_imports.get(&r).map(|&i| u64::from(i)).or_else(|| self.values.get(&r).copied())
    }
    pub fn is_stub(&self, value: u64) -> bool {
        (u64::from(self.weak_start)..u64::from(self.weak_end)).contains(&value)
            || self.signature_stub_ids.contains(&value)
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
        // Applied directly: proving and replaying a retained chunk cost twice
        // the relocation it skips (a Rust program's emit: 127 ms against 46).
        self.apply(oi, c, data_index, tombstone, code_offsets, Destination { bytes, offsets: None })
    }
    fn apply(
        &self,
        oi: usize,
        c: &Chunk<'_>,
        data_index: Option<usize>,
        tombstone: Option<u64>,
        code_offsets: &Locations,
        destination: Destination<'_>,
    ) -> Result<()> {
        let Destination { bytes, mut offsets } = destination;
        let debug = tombstone.is_some();
        let opts = self.opts;
        let objects = self.objects;
        let type_maps = self.type_maps;
        let custom_offsets = self.custom_offsets;
        let values = self.values;
        let dynamic_got = self.dynamic_got;
        let got = self.got;
        let table_ids = self.table_ids;
        let custom_strings = self.custom_strings;
        let strings = self.strings;
        let address_limit = self.address_limit;
        let tls_base = self.tls_base;
        let data_addrs = self.data_addrs;
        let resolve = |r| self.resolve(r);
        let is_stub = |value| self.is_stub(value);
        for r in objects[oi].relocs(c) {
            // A direct function index has no data address, TLS, or table-slot
            // adjustment. Parsing already checked its kind and field bounds.
            if r.kind == 0
                && !debug
                && let Some(value) = self.function_value(resolve((oi, r.index())))
            {
                let field = &mut bytes[r.offset..r.offset + r.width()];
                r.write_value(field, truncate(r.width(), value))?;
                continue;
            }
            if opts.pic() && !debug && matches!(r.kind, 2 | 5 | 16 | 19) {
                ensure!(data_index.is_some(), "absolute dynamic relocation outside data; compile with -fPIC");
                // __wasm_apply_data_relocs stores the address. As in wasm-ld,
                // the word holds it relative to the module's bases first, or
                // 0 for an imported symbol.
                let target = resolve((oi, r.index()));
                let symbol = &objects[target.0].symbols[target.1];
                if dynamic_got.contains_key(&target)
                    || symbol.undefined()
                    || symbol.flags & 0x100 != 0
                    || (matches!(r.kind, 2 | 19)
                        && (table_ids.for_symbol(Some(target), values[&target]).is_none() || is_stub(values[&target])))
                {
                    bytes[r.offset..r.offset + r.width()].fill(0);
                    continue;
                }
            }
            let target = if r.kind == 6 { None } else { Some(resolve((oi, r.index()))) };
            ensure!(
                !matches!(r.kind, 21 | 25) || !target.is_some_and(|t| objects[t.0].symbols[t.1].undefined()),
                "relocation R_WASM_MEMORY_ADDR_TLS_SLEB{} cannot be used against an undefined symbol",
                if r.kind == 25 { "64" } else { "" }
            );
            // As in wasm-ld, non-PIC data takes an imported data or function
            // address at load time, from __wasm_apply_data_relocs.
            if !dynamic_got.is_empty()
                && !debug
                && data_index.is_some()
                && matches!(r.kind, 2 | 5 | 16 | 19)
                && target.is_some_and(|t| dynamic_got.contains_key(&t))
            {
                bytes[r.offset..r.offset + r.width()].fill(0);
                continue;
            }
            let field = &mut bytes[r.offset..r.offset + r.width()];
            // `None` marks a symbol without an output value: a collected
            // function or data symbol, or (for offsets) an imported function.
            let value = if r.kind == 6 {
                Some(u64::from(type_maps[oi][r.index()]))
            } else if matches!(r.kind, 8 | 22) {
                let target = target.expect("function-offset relocation target");
                let obj = &objects[target.0];
                let value = obj.symbols[target.1]
                    .index
                    .checked_sub(obj.imports.len() as u32)
                    .and_then(|ci| code_offsets.get((target.0, ci as usize)))
                    .map(|location| location.relocation_address(r.addend))
                    .transpose()?;
                if value.is_some()
                    && let Some(offsets) = offsets.as_mut()
                    && let Some(di) = data_index
                {
                    offsets.push((oi, di, r.clone()));
                }
                value
            } else if r.kind == 0
                && let Some(&index) = target.and_then(|t| self.call_imports.get(&t))
            {
                Some(u64::from(index))
            } else if r.kind == 9 {
                let offset = custom_offsets.get(&(oi, objects[oi].symbols[r.index()].index as usize));
                ensure!(debug || offset.is_some(), "relocation to missing custom section");
                offset.map(|&offset| u64::from(offset))
            } else {
                values.get(&target.expect("symbol relocation target")).copied()
            };
            // As in wasm-ld, a symbol is live in a custom section when its
            // function or segment is emitted, though nothing references it.
            let value = match (value, target) {
                (None, Some(target)) if debug => self.emitted_value(target),
                _ => value,
            };
            let mut value = match (value, tombstone) {
                (Some(value), _) => value,
                // Like wasm-ld, custom-section relocations against dead
                // symbols get the section's tombstone, or their addend when
                // it has none. A debug-only reference to one of the linker's
                // globals (a frame base) is not live, but names the global
                // when the output has it for other reasons; as in current
                // wasm-ld, an absent one (an unused __stack_pointer, or
                // __tls_base without shared memory) gets the tombstone.
                (None, Some(tombstone)) => {
                    let index = target
                        .map(|t| &objects[t.0].symbols[t.1])
                        .filter(|symbol| {
                            symbol.kind == 2
                                && symbol.undefined()
                                && matches!(
                                    symbol.name,
                                    "__stack_pointer" | "__memory_base" | "__table_base" | "__tls_base"
                                )
                        })
                        .and_then(|symbol| self.synthetic_global_indices.get(symbol.name));
                    let value = match index {
                        Some(&index) => index,
                        None if tombstone == 0 => r.addend as u64,
                        None => tombstone,
                    };
                    r.write_value(field, truncate(r.width(), value))?;
                    continue;
                }
                (None, None) if matches!(r.kind, 8 | 22) => r.addend as u64,
                // A function imported only by address has just its GOT entry.
                (None, None)
                    if matches!(r.kind, 7 | 13)
                        && let Some(&index) = target.and_then(|t| got.get(&t)) =>
                {
                    u64::from(index)
                }
                // A weak undefined function that nothing calls has no stub
                // (see bald-wasm-imports); as in wasm-ld, its address is null.
                (None, None)
                    if matches!(r.kind, 1 | 2 | 18 | 19)
                        && target.is_some_and(|t| {
                            let symbol = &objects[t.0].symbols[t.1];
                            symbol.kind == 0 && symbol.undefined()
                        }) =>
                {
                    r.write_value(field, 0)?;
                    continue;
                }
                (None, None) => bail!("missing relocation value"),
            };
            ensure!(
                debug
                    || !target.is_some_and(|r| dynamic_got.contains_key(&r))
                    || matches!(r.kind, 0 | 7 | 13 | 20)
                    || (matches!(r.kind, 11 | 12 | 17 | 21 | 23 | 24 | 25)
                        && target.is_some_and(|r| !objects[r.0].symbols[r.1].undefined())),
                "dynamic data import requires a GOT relocation; compile input with -fPIC"
            );
            if matches!(r.kind, 7 | 13) && target.is_some_and(|r| got.contains_key(&r)) {
                value = u64::from(got[&target.unwrap()]);
            }
            if matches!(r.kind, 1 | 2 | 12 | 18 | 19 | 24) {
                // wasm-ld 18 assigns table slots only from code and data
                // relocations and writes 0 for a function without one.
                value = match table_ids.for_symbol(target, value) {
                    Some(&index) if !is_stub(value) => {
                        index - if matches!(r.kind, 12 | 24) { opts.table_base } else { 0 }
                    }
                    None if !debug && !is_stub(value) => bail!("missing function table index"),
                    _ => 0,
                };
            }
            if matches!(r.kind, 3..=5 | 9 | 11 | 14..=17 | 21 | 23 | 25 | 27)
                && !target.is_some_and(|target| {
                    let symbol = &objects[target.0].symbols[target.1];
                    symbol.kind == 1 && symbol.undefined()
                })
            {
                let merged = if r.kind == 9 {
                    u64::try_from(r.addend).ok().and_then(|offset| {
                        custom_strings.address((oi, objects[oi].symbols[r.index()].index as usize), offset)
                    })
                } else {
                    target.and_then(|target| {
                        let symbol = &objects[target.0].symbols[target.1];
                        if symbol.kind != 1
                            || symbol.undefined()
                            || symbol.common()
                            || symbol.absolute()
                            || !objects[target.0].data_strings[symbol.index as usize]
                        {
                            return None;
                        }
                        let offset = u64::try_from(i128::from(symbol.offset) + i128::from(r.addend)).ok()?;
                        strings.address((target.0, symbol.index as usize), offset)
                    })
                };
                // Signed and fixed-width fields wrap modulo the address
                // width, as in wasm-ld: `i32.const arr-1200` may encode a
                // negative offset. An unsigned memarg offset cannot, and a
                // 32-bit field cannot hold a wider memory64 address, so
                // keep rejecting those out-of-range values.
                let n = merged.map_or(i128::from(value) + i128::from(r.addend), i128::from);
                ensure!(
                    match r.kind {
                        3 | 14 => (0..=i128::from(address_limit)).contains(&n),
                        4 | 5 | 11 | 21 if address_limit > u64::from(u32::MAX) => {
                            (i128::from(if r.signed() { i32::MIN } else { 0 })..=i128::from(u32::MAX)).contains(&n)
                        }
                        _ => true,
                    },
                    "memory relocation overflow"
                );
                value = n as u64;
            }
            if matches!(r.kind, 21 | 25)
                && !debug
                && opts.multithreaded()
                && let Some(t) = target
                && let symbol = &objects[t.0].symbols[t.1]
                && symbol.kind == 1
                && !symbol.undefined()
                && !symbol.absolute()
                && !symbol.common()
                && !objects[t.0].data[symbol.index as usize].tls
            {
                bail!(
                    "{}: relocation R_WASM_MEMORY_ADDR_TLS_SLEB{} cannot be used against `{}` in non-TLS section: {}",
                    member(&objects[oi].name),
                    if r.kind == 25 { "64" } else { "" },
                    symbol.name,
                    bald_wasm_segments::segments::name(
                        objects[t.0].data_names[symbol.index as usize],
                        false,
                        opts.merge_data_segments
                    )
                );
            }
            if (matches!(r.kind, 21 | 25)
                || (opts.shared_memory()
                    && !debug
                    && !matches!(r.kind, 7 | 13)
                    && target.is_some_and(|t| {
                        let s = &objects[t.0].symbols[t.1];
                        s.kind == 1
                            && !s.undefined()
                            && !s.absolute()
                            && !s.common()
                            && objects[t.0].data[s.index as usize].tls
                    })))
                && !target.is_some_and(|r| objects[r.0].symbols[r.1].undefined())
            {
                value = value.wrapping_sub(tls_base);
            }
            if matches!(r.kind, 23 | 27) && !target.is_some_and(|r| objects[r.0].symbols[r.1].undefined()) {
                let di = data_index.context("local-relative memory relocation outside data")?;
                value = value.wrapping_sub(data_addrs[oi][di].expect("missing data address") + r.offset as u64);
                // The field holds the distance to the target, so range-check
                // that rather than the absolute address.
                ensure!(
                    r.kind == 27
                        || address_limit <= u64::from(u32::MAX)
                        || (i64::from(i32::MIN)..=i64::from(u32::MAX)).contains(&(value as i64)),
                    "memory relocation overflow"
                );
            }
            if r.kind == 23 {
                value &= u64::from(u32::MAX);
            }
            r.write_value(field, truncate(r.width(), value))?;
        }
        if debug && self.tls_debug {
            self.tls_relative_debug(oi, c, bytes)?;
        }
        Ok(())
    }
    /// Debug info locates a TLS variable relative to __tls_base (wasm-ld's
    /// getVA). Kept out of the main loop: only debug sections of outputs
    /// with TLS data need it.
    #[cold]
    #[inline(never)]
    fn tls_relative_debug(&self, oi: usize, c: &Chunk<'_>, bytes: &mut [u8]) -> Result<()> {
        for r in self.objects[oi].relocs(c) {
            if !matches!(r.kind, 5 | 16) {
                continue;
            }
            let t = self.resolve((oi, r.index()));
            let symbol = &self.objects[t.0].symbols[t.1];
            if symbol.kind != 1
                || symbol.flags & 0x100 == 0
                || symbol.undefined()
                || (self.values.get(&t).is_none() && self.emitted_value(t).is_none())
            {
                continue;
            }
            let field = &mut bytes[r.offset..r.offset + r.width()];
            let value = if r.width() == 4 {
                u64::from(u32::from_le_bytes(field.try_into()?))
            } else {
                u64::from_le_bytes(field.try_into()?)
            };
            r.write_value(field, truncate(r.width(), value.wrapping_sub(self.tls_base)))?;
        }
        Ok(())
    }
    /// The address or function index of a defined symbol without an output
    /// value whose function or segment is emitted anyway.
    #[cold]
    #[inline(never)]
    fn emitted_value(&self, (oi, si): (usize, usize)) -> Option<u64> {
        let object = &self.objects[oi];
        let symbol = &object.symbols[si];
        if symbol.undefined() || symbol.common() || symbol.absolute() || object.discarded(symbol) {
            return None;
        }
        let index = symbol.index as usize;
        match symbol.kind {
            0 => self.function_ids[oi][index.checked_sub(object.imports.len())?].map(u64::from),
            1 => {
                if object.data_strings[index]
                    && let Some(address) = self.strings.address((oi, index), symbol.offset)
                {
                    return Some(address);
                }
                self.data_addrs[oi][index]?.checked_add(symbol.offset)
            }
            _ => None,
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
        let mut bytes = c.bytes.to_vec();
        self.in_place(oi, c, data_index, tombstone, code_offsets, &mut bytes)?;
        Ok(bytes)
    }
    /// Capture only function-offset data relocations during the existing walk.
    pub fn patch_data(
        &self,
        oi: usize,
        di: usize,
        code_offsets: &Locations,
        offsets: &mut FunctionOffsets,
    ) -> Result<Vec<u8>> {
        let chunk = &self.objects[oi].data[di];
        let mut bytes = chunk.bytes.to_vec();
        self.apply(
            oi,
            chunk,
            Some(di),
            None,
            code_offsets,
            Destination { bytes: &mut bytes, offsets: Some(offsets) },
        )?;
        Ok(bytes)
    }
}
