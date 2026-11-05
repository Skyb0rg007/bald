//! Emit prelaid-out code and retained relocations. Final layout and runtime
//! code remain in the linker; partial links share the relocation encoder.

use anyhow::{Context, Result, bail, ensure};
use bald_wasm_binary::Ref;
use bald_wasm_binary::binary::{Reader, blob, name, section, sint, uint, uint_bytes, uint_len};
use bald_wasm_object::object::{Object, Reloc};
use bald_wasm_options::Options;
use bald_wasm_segments::segments;
use bald_wasm_strings::strings::Strings;
use bald_wasm_values::values;
use bald_wasm_wrap::wrap;
use hashbrown::HashMap;
use std::collections::BTreeMap;

/// Fill the already planned native-function portion of CODE. The count prefix
/// and synthetic function prefix are already in `output`.
/// Jobs own disjoint, consecutive output spans, with at most four jobs per
/// existing worker. No per-function staging buffer or unbounded result queue.
pub fn code_bodies(
    output: &mut Vec<u8>,
    functions: &[Ref],
    end: usize,
    range: impl Fn(Ref) -> Result<std::ops::Range<usize>> + Sync,
    write: impl Fn(Ref, &mut [u8]) -> Result<()> + Sync,
    pool: Option<&rayon::ThreadPool>,
) -> Result<()> {
    use rayon::prelude::*;
    let start = output.len();
    ensure!(end >= start, "invalid planned code size");
    if functions.is_empty() {
        ensure!(end == start, "code bytes without functions");
        return Ok(());
    }
    let pool = pool.filter(|pool| pool.current_num_threads() > 1 && functions.len() > 1 && end - start >= 128 * 1024);
    let jobs = pool.map_or(1, |pool| pool.current_num_threads().saturating_mul(4)).min(functions.len());
    output.resize(end, 0);
    let mut spans = Vec::with_capacity(jobs);
    let mut remaining = &mut output[start..];
    let mut cursor = start;
    for functions in functions.chunks(functions.len().div_ceil(jobs)) {
        let end = range(*functions.last().unwrap())?.end;
        let size = end.checked_sub(cursor).context("invalid code span order")?;
        let (bytes, rest) = remaining.split_at_mut_checked(size).context("code span exceeds planned output")?;
        spans.push((functions, cursor, bytes));
        remaining = rest;
        cursor = end;
    }
    ensure!(remaining.is_empty(), "code size changed after layout");
    let fill = |(functions, mut cursor, mut bytes): (&[Ref], usize, &mut [u8])| -> Result<()> {
        for &key in functions {
            let range = range(key)?;
            let size = range.end.checked_sub(range.start).context("invalid code body range")?;
            let (header, header_len) = uint_bytes(size.try_into()?);
            let header = &header[..header_len];
            ensure!(cursor.checked_add(header.len()) == Some(range.start), "code header changed after layout");
            let (prefix, rest) = bytes.split_at_mut_checked(header.len()).context("invalid code header range")?;
            prefix.copy_from_slice(header);
            let (body, rest) = rest.split_at_mut_checked(size).context("invalid code body range")?;
            write(key, body)?;
            bytes = rest;
            cursor = range.end;
        }
        ensure!(bytes.is_empty(), "unwritten code span");
        Ok(())
    };
    if let Some(pool) = pool {
        // Keep errors in original function order, not worker completion order.
        let results: Vec<_> = pool.install(|| spans.into_par_iter().map(fill).collect());
        for result in results {
            result?;
        }
    } else {
        for span in spans {
            fill(span)?;
        }
    }
    Ok(())
}

pub fn relocation_payload(section: u32, relocs: &[Reloc]) -> Result<Vec<u8>> {
    let mut p = vec![];
    uint(&mut p, section);
    uint(&mut p, relocs.len().try_into()?);
    for rel in relocs {
        p.push(rel.kind);
        uint(&mut p, rel.offset.try_into()?);
        uint(&mut p, rel.index);
        if matches!(rel.kind, 3..=5 | 8 | 9 | 11 | 21 | 23) {
            sint(&mut p, rel.addend.try_into()?);
        } else if matches!(rel.kind, 14..=17 | 22 | 25 | 27) {
            bald_binary_write::write_sleb128(&mut p, rel.addend);
        }
    }
    Ok(p)
}
fn custom(output: &mut Vec<u8>, label: &str, body: &[u8]) {
    let mut p = vec![];
    name(&mut p, label);
    p.extend(body);
    section(output, 0, &p);
}

pub struct Final<'a, 'b> {
    pub opts: &'a Options,
    pub objects: &'a [Object<'b>],
    pub active: &'a [bool],
    pub resolve: &'a dyn Fn(Ref) -> Ref,
    pub symbols: &'a [Ref],
    pub values: &'a values::SymbolValues,
    pub functions: &'a [(usize, usize)],
    /// Final indices include every synthetic or interleaved function body.
    pub function_ids: &'a bald_ragged_table::RaggedTable<Option<u32>>,
    pub globals: &'a [(usize, usize)],
    pub synthetic_globals: usize,
    pub synthetic_global_indices: &'a HashMap<String, u64>,
    pub tags: &'a std::collections::BTreeSet<(usize, usize)>,
    pub data: &'a [(usize, usize)],
    pub passive_data: &'a [(usize, usize)],
    pub data_addrs: &'a bald_ragged_table::RaggedTable<Option<u64>>,
    pub code_offsets: &'a bald_wasm_compress::compress::locations::Locations,
    pub type_maps: &'a [Vec<u32>],
    pub custom_offsets: &'a HashMap<(usize, usize), u32>,
    pub custom_strings: &'a Strings,
    pub strings: &'a Strings,
    pub segments: &'a [segments::Output<'a>],
    pub imported: [usize; 6],
    /// The GOT import of each symbol reached through one.
    pub dynamic_got: &'a BTreeMap<Ref, u32>,
    /// The indirect function table's index, when the output has one.
    pub indirect_table: Option<u32>,
    /// The functions whose exports call them through a command wrapper.
    pub wrapper_ids: &'a HashMap<Ref, u32>,
    /// Defined ABI helper indices, in pre-input symbol insertion order.
    pub abi_exports: u8,
    pub ctors_id: Option<u32>,
    pub tls_id: Option<u32>,
    /// The constructors by priority, as `__wasm_call_ctors` calls them.
    pub constructors: &'a [(u32, Ref)],
}
impl Final<'_, '_> {
    pub fn append(&self, output: &mut Vec<u8>) -> Result<()> {
        // The ABI definitions precede every input, whether their first use is
        // an input relocation or an explicitly requested export.
        let early = [
            Some("__wasm_call_ctors"),
            (!self.opts.pic()).then_some(self.opts.stack_pointer_name()),
            self.opts.multithreaded().then_some(self.opts.tls_base_name()),
            self.opts.multithreaded().then_some("__tls_size"),
            self.opts.multithreaded().then_some("__tls_align"),
            self.opts.multithreaded().then_some("__wasm_init_tls"),
        ];
        let mut reader = Reader::new(output);
        reader.take(8)?;
        let mut sections = HashMap::new();
        let mut custom_sections = BTreeMap::new();
        let mut data_offsets = Vec::new();
        let mut global_fields = Vec::new();
        let mut index = 0u32;
        while !reader.done() {
            let id = reader.byte()?;
            let mut body = Reader::new(reader.blob()?);
            if id == 0 {
                // Only input custom sections get section symbols, as in
                // wasm-ld; dylink.0 is the linker's own.
                let label = body.name()?;
                if label != "dylink.0" {
                    custom_sections.insert(label, index);
                }
            } else {
                sections.insert(id, index);
            }
            if id == 6 && self.globals.iter().any(|&(oi, gi)| !self.objects[oi].defined_globals[gi].relocs.is_empty()) {
                for gi in 0..body.u32()? as usize {
                    bald_wasm_value_types::read_global(&mut body)?;
                    let start = body.pos;
                    let refs = bald_wasm_const_expr::global::read(&mut body)?;
                    if gi >= self.synthetic_globals && gi - self.synthetic_globals < self.globals.len() {
                        global_fields.push((start, refs));
                    }
                }
            }
            if id == 11 {
                for _ in 0..body.u32()? {
                    let bytes = body.data_segment()?;
                    data_offsets.push(body.pos - bytes.len());
                }
            }
            index += 1;
        }
        let combined = self.opts.pic() && !self.opts.shared_memory();
        let segment_index = segments::AddressIndex::new(self.segments);
        let data_location = |value: u64| -> Option<(u32, u64)> {
            // Cooperative threading's TLS templates stay segments of their
            // own in PIC output.
            let template = (self.opts.cooperative_threading())
                .then(|| segment_index.containing_or_end(value))
                .flatten()
                .map(|index| &self.segments[index])
                .filter(|s| s.runtime.tls);
            if let Some(s) = template {
                return s.runtime.index.map(|i| (i, value - s.runtime.address));
            }
            if combined {
                return (data_offsets.len() > self.passive_data.len())
                    .then_some((self.passive_data.len() as u32, value));
            }
            segment_index
                .containing_or_end(value)
                .map(|index| &self.segments[index])
                .and_then(|s| s.runtime.index.map(|i| (i, value - s.runtime.address)))
        };
        let retained = self.retained_values();
        let symbols = &retained.symbols;
        let mut symbol_ids = values::IndexedValues::new(self.objects.iter().map(|o| o.symbols.len()));
        let mut symtab = vec![];
        // Each input keeps its own undefined symbol for a name the link
        // supplies (__stack_pointer, an import); like wasm-ld, list it once.
        let mut undefined_ids = HashMap::new();
        let mut count = 0;
        // As in wasm-ld, the global symbols come first, in the order their
        // names first appear in the inputs, then each input's local ones.
        let mut first_seen = HashMap::new();
        let mut abi_used = [false; 6];
        let linker = |oi: usize| self.objects[oi].name.starts_with("<linker-");
        // ABI definitions depend on live references. Alias-only retention
        // supplies extra values locally, so require the original live value.
        for &(oi, si) in symbols {
            let symbol = &self.objects[oi].symbols[si];
            // output_name only strips __real_; an ABI spelling and any
            // alias that can produce it therefore already begin with __.
            if !symbol.name.starts_with("__") || !self.active[oi] || linker(oi) || symbol.local() {
                continue;
            }
            let output_name = wrap::output_name(self.opts, symbol.name);
            if output_name.starts_with("__")
                && let Some(i) = early.iter().position(|abi| *abi == Some(output_name))
            {
                abi_used[i] |= self.values.get(&(oi, si)).is_some();
            }
        }
        for (oi, object) in (self.objects.iter().enumerate()).filter(|&(oi, _)| self.active[oi] && !linker(oi)) {
            for (si, s) in object.symbols.iter().enumerate().filter(|(_, s)| !s.local()) {
                let rank = object.symbol_rank(oi, si);
                first_seen
                    .entry(wrap::output_name(self.opts, s.name))
                    .and_modify(|old| *old = std::cmp::min(*old, rank))
                    .or_insert(rank);
            }
            // Legacy objects synthesize the ABI table while being read,
            // before symbols from the next input are inserted.
            if object.tables.iter().any(|t| t.name == "__indirect_function_table")
                && !object.symbols.iter().any(|s| s.kind == 5)
            {
                first_seen.entry("__indirect_function_table").or_insert_with(|| object.implicit_table_rank(oi));
            }
        }
        const TABLE: &str = "__indirect_function_table";
        for (i, abi) in early.iter().enumerate() {
            let Some(abi) = abi else { continue };
            if self.abi_exports & (1 << i) == 0 && !abi_used[i] {
                continue;
            }
            let (kind, value) = match *abi {
                "__wasm_call_ctors" => (0, self.ctors_id.map(u64::from)),
                "__wasm_init_tls" => (0, self.tls_id.map(u64::from)),
                _ => (2, self.synthetic_global_indices.get(*abi).copied()),
            };
            let Some(value) = value else { continue };
            undefined_ids.insert((kind, *abi, value), count);
            count += 1;
            symtab.push(kind);
            // An explicit entry is visible, while other ABI definitions
            // retain their visibility independently of ordinary exports.
            let visible = *abi == self.opts.stack_pointer_name() || self.opts.entry.as_deref() == Some(*abi);
            uint(&mut symtab, if visible { 0 } else { 4 });
            uint(&mut symtab, value.try_into()?);
            name(&mut symtab, abi);
        }
        // PIC bases exist independently of input references. Their symbol
        // indices precede the inputs, just like the imported ABI globals.
        if self.opts.pic() {
            for base in ["__memory_base", "__table_base", "__table_base32"] {
                let Some(&value) = self.synthetic_global_indices.get(base) else { continue };
                undefined_ids.insert((2, base, value), count);
                count += 1;
                symtab.push(2);
                uint(&mut symtab, 0x10);
                uint(&mut symtab, value.try_into()?);
            }
        }
        let rank = |r: &Ref| {
            let s = &self.objects[r.0].symbols[r.1];
            let name = wrap::output_name(self.opts, s.name);
            if let Some(i) = early.iter().position(|early| *early == Some(name)) {
                (0, i, 0)
            } else {
                let (oi, si) = first_seen.get(name).copied().unwrap_or_else(|| self.objects[r.0].symbol_rank(r.0, r.1));
                (1, oi, si)
            }
        };
        // As in wasm-ld, the linker's own symbols are listed when an input
        // refers to them.
        let mut globals: Vec<Option<Ref>> = (symbols.iter())
            .filter(|r| !self.objects[r.0].symbols[r.1].local())
            .filter(|r| {
                !linker(r.0)
                    || first_seen.contains_key(wrap::output_name(self.opts, self.objects[r.0].symbols[r.1].name))
            })
            .map(|&r| Some(r))
            .collect();
        // The linker's indirect function table, where an input names it, or
        // after the inputs' symbols.
        let table = self.indirect_table.filter(|_| {
            first_seen.contains_key(TABLE)
                && !(symbols.iter()).any(|r| {
                    let s = &self.objects[r.0].symbols[r.1];
                    s.kind == 5 && s.name == TABLE
                })
        });
        if table.is_some() {
            globals.push(None);
        }
        let (oi, si) = first_seen.get(TABLE).copied().unwrap_or((usize::MAX, 0));
        let table_rank = (1, oi, si);
        // Ranking resolves input names; compute it once per retained global.
        globals.sort_by_cached_key(|r| r.map_or(table_rank, |r| rank(&r)));
        let ordered = globals
            .into_iter()
            .chain((symbols.iter()).filter(|r| self.objects[r.0].symbols[r.1].local()).map(|&r| Some(r)));
        for r in ordered {
            let Some(r) = r else {
                let index = table.expect("indirect table symbol");
                count += 1;
                symtab.push(5);
                if (index as usize) < self.imported[5] {
                    uint(&mut symtab, 0x90);
                    uint(&mut symtab, index);
                } else {
                    uint(&mut symtab, 4);
                    uint(&mut symtab, index);
                    name(&mut symtab, TABLE);
                }
                continue;
            };
            let s = &self.objects[r.0].symbols[r.1];
            // A weak undefined function taken only by address has no index:
            // it gets no symbol, and `add` drops relocations against it.
            let Some(&value) = retained.get(&r) else {
                continue;
            };
            if s.undefined() {
                if let Some(&id) = undefined_ids.get(&(s.kind, s.name, value)) {
                    symbol_ids.insert(r, id);
                    continue;
                }
                undefined_ids.insert((s.kind, s.name, value), count);
            }
            symbol_ids.insert(r, count);
            count += 1;
            let mut flags = s.flags;
            if s.common() {
                flags &= !3;
            }
            if matches!(s.kind, 0 | 2 | 4 | 5) {
                if value >= self.imported[s.kind as usize] as u64 {
                    flags &= !0x10;
                } else if wrap::output_name(self.opts, s.name) != s.name {
                    flags |= 0x40;
                }
            }
            if s.kind == 2
                && flags & 0x10 == 0
                && s.name != self.opts.stack_pointer_name()
                && self.synthetic_global_indices.contains_key(s.name)
            {
                flags |= 4;
            }
            // wasm-ld defines the indirect function table hidden.
            if s.kind == 5 && s.name == TABLE && flags & 0x10 == 0 {
                flags = 4;
            }
            // wasm-ld makes the entry symbol visible, as it exports it,
            // unless a command wrapper takes over its exports: then the
            // wrapped function is hidden and no longer exported.
            if self.wrapper_ids.contains_key(&r) {
                flags = (flags | 4) & !0x20;
            } else if !s.local() && !s.undefined() && self.opts.entry.as_deref() == Some(s.name) {
                flags &= !4;
            }
            let weak_stub = (s.kind == 0 && s.undefined() && s.weak() && value >= self.imported[0] as u64)
                .then(|| format!("undefined_weak:{}", s.name));
            if weak_stub.is_some() {
                flags = 6;
            }
            // As in wasm-ld, an import's name is its symbol's unless the
            // symbol names it explicitly.
            let named = flags & 0x10 == 0 || flags & 0x40 != 0;
            let location =
                if s.kind == 1 && !s.undefined() && !s.absolute() && !self.objects[r.0].name.starts_with("<linker-") {
                    data_location(value)
                } else {
                    None
                };
            if s.kind == 1 && !s.undefined() && location.is_none() {
                flags |= 0x200;
            }
            symtab.push(s.kind);
            uint(&mut symtab, flags);
            match s.kind {
                0 | 2 | 4 | 5 => {
                    uint(&mut symtab, value.try_into()?);
                    if named {
                        name(&mut symtab, weak_stub.as_deref().unwrap_or_else(|| wrap::output_name(self.opts, s.name)));
                    }
                }
                1 => {
                    name(&mut symtab, wrap::output_name(self.opts, s.name));
                    if !s.undefined() {
                        let (segment, offset) = location.unwrap_or((0, value));
                        uint(&mut symtab, segment);
                        bald_binary_write::write_uleb128(&mut symtab, offset);
                        bald_binary_write::write_uleb128(&mut symtab, s.size);
                    }
                }
                _ => bail!("unsupported retained symbol kind {}", s.kind),
            }
        }
        // A function taken only by address has no index; its GOT relocations
        // name the GOT.func import, an undefined global under its name.
        let got_only: Vec<(Ref, u32)> = self
            .dynamic_got
            .iter()
            .filter(|&(r, _)| {
                let s = &self.objects[r.0].symbols[r.1];
                s.kind == 0 && s.undefined() && symbol_ids.get(r).is_none()
            })
            .map(|(&r, &index)| (r, index))
            .collect();
        for (r, index) in got_only {
            let s = &self.objects[r.0].symbols[r.1];
            if let Some(&id) = undefined_ids.get(&(2, s.name, u64::from(index))) {
                symbol_ids.insert(r, id);
                continue;
            }
            undefined_ids.insert((2, s.name, u64::from(index)), count);
            symbol_ids.insert(r, count);
            count += 1;
            symtab.push(2);
            // LLVM refuses a weak undefined global: the import info carries it.
            uint(&mut symtab, 0x10 | 0x40);
            uint(&mut symtab, index);
            name(&mut symtab, wrap::output_name(self.opts, s.name));
        }
        let mut section_symbols = HashMap::new();
        for (i, (label, &section)) in custom_sections.iter().enumerate() {
            section_symbols.insert(label.as_str(), count + i);
            symtab.push(3);
            uint(&mut symtab, 2);
            uint(&mut symtab, section);
        }
        // Ranking and undefined coalescing are finished. Release their maps
        // before allocating the encoded linking section and relocations.
        drop(first_seen);
        drop(undefined_ids);
        let count: u32 = (count + custom_sections.len()).try_into()?;
        let mut linking = vec![2, 8];
        uint(&mut linking, (uint_len(count) + symtab.len()).try_into()?);
        uint(&mut linking, count);
        linking.extend_from_slice(&symtab);
        drop(symtab);
        let mut info = vec![];
        uint(&mut info, data_offsets.len().try_into()?);
        for &(oi, di) in self.passive_data {
            name(&mut info, self.objects[oi].data_names[di]);
            uint(&mut info, self.objects[oi].data[di].alignment());
            uint(&mut info, u32::from(self.objects[oi].data[di].retain) << 2);
        }
        let mut alignments = vec![0; data_offsets.len()];
        for &(oi, di) in self.data {
            if let Some((index, _)) = self.data_addrs[oi][di].and_then(data_location) {
                alignments[index as usize] = alignments[index as usize].max(self.objects[oi].data[di].alignment());
            }
        }
        if combined && data_offsets.len() > self.passive_data.len() {
            // The one segment at __memory_base is as aligned as its data;
            // cooperative threading's TLS templates follow it.
            name(&mut info, segments::combined_name(self.segments, self.opts.cooperative_threading()));
            uint(&mut info, alignments[self.passive_data.len()]);
            uint(&mut info, 0);
            for segment in (self.segments.iter()).filter(|s| self.opts.cooperative_threading() && s.runtime.tls) {
                if let Some(index) = segment.runtime.index {
                    name(&mut info, &segment.name);
                    uint(&mut info, alignments[index as usize]);
                    uint(&mut info, 2);
                }
            }
        } else {
            for segment in self.segments.iter().filter(|s| s.runtime.index.is_some()) {
                name(&mut info, &segment.name);
                uint(&mut info, alignments[segment.runtime.index.unwrap() as usize]);
                uint(&mut info, u32::from(segment.runtime.tls) << 1);
            }
        }
        // As in wasm-ld, a module without data segments has no segment
        // info, and the init functions follow it.
        if !data_offsets.is_empty() {
            linking.push(5);
            blob(&mut linking, &info);
        }
        let init: Vec<_> = (self.constructors.iter())
            .filter_map(|&(priority, r)| symbol_ids.get(&r).map(|&id| (priority, id)))
            .collect();
        if !init.is_empty() {
            info.clear();
            uint(&mut info, init.len().try_into()?);
            for (priority, id) in init {
                uint(&mut info, priority);
                uint(&mut info, id.try_into()?);
            }
            linking.push(6);
            blob(&mut linking, &info);
        }
        self.append_comdats(&mut linking, &data_location)?;
        custom(output, "linking", &linking);
        drop(linking);
        drop(info);
        let mut groups: BTreeMap<(u32, String), Vec<Reloc>> = BTreeMap::new();
        let mut add = |oi: usize, rel: &Reloc, section: u32, label: &str, offset: usize| -> Result<()> {
            let mut new = rel.clone();
            new.offset = offset;
            if rel.kind == 6 {
                new.index = self.type_maps[oi][rel.index()];
            } else if rel.kind == 9 {
                let input_section = self.objects[oi].symbols[rel.index()].index as usize;
                let input = self.objects[oi]
                    .custom
                    .iter()
                    .find(|c| c.section == input_section)
                    .context("missing relocation section")?;
                if !self.custom_offsets.contains_key(&(oi, input_section)) {
                    return Ok(());
                }
                new.index = section_symbols
                    .get(input.name.as_str())
                    .copied()
                    .context("missing output section symbol")?
                    .try_into()?;
                new.addend = u64::try_from(rel.addend)
                    .ok()
                    .and_then(|offset| self.custom_strings.address((oi, input_section), offset))
                    .map_or_else(
                        || {
                            // A losing COMDAT section has no output offset.
                            self.custom_offsets
                                .get(&(oi, input_section))
                                .map(|&offset| i128::from(offset) + i128::from(rel.addend))
                                .context("relocation to discarded custom section")
                        },
                        |address| Ok(i128::from(address)),
                    )?
                    .try_into()?;
            } else {
                let target = (self.resolve)((oi, rel.index()));
                // A GOT-only function has no function index. Its data
                // address is installed by __wasm_apply_data_relocs, and
                // debug function references are tombstoned. Only actual GOT
                // global-index references can name its retained global.
                if self.objects[target.0].symbols[target.1].kind == 0
                    && self.dynamic_got.contains_key(&target)
                    && retained.get(&target).is_none()
                    && !matches!(rel.kind, 7 | 13)
                {
                    return Ok(());
                }
                let Some(&id) = symbol_ids.get(&target) else {
                    // Debug references to discarded chunks are already tombstoned.
                    return Ok(());
                };
                new.index = id.try_into()?;
                let s = &self.objects[target.0].symbols[target.1];
                if s.kind == 1
                    && !s.undefined()
                    && !s.absolute()
                    && !s.common()
                    && let Ok(offset) = u64::try_from(i128::from(s.offset) + i128::from(rel.addend))
                    && let Some(address) = self.strings.address((target.0, s.index as usize), offset)
                {
                    new.addend = (i128::from(address)
                        - i128::from(*retained.get(&target).expect("retained relocation target")))
                    .try_into()?;
                }
                if matches!(rel.kind, 8 | 22) && !s.undefined() && rel.addend >= 0 {
                    let ci = s.index as usize - self.objects[target.0].imports.len();
                    if let Some(location) = self.code_offsets.get((target.0, ci)) {
                        // Relocation addends are signed, including references
                        // immediately before the function's first byte.
                        new.addend =
                            (i128::from(location.address(rel.addend)?) - i128::from(location.start)).try_into()?;
                    }
                }
            }
            groups.entry((section, label.into())).or_default().push(new);
            Ok(())
        };
        for &(oi, ci) in self.functions {
            let location = self.code_offsets.get((oi, ci)).expect("missing code offset");
            for rel in self.objects[oi].relocs(&self.objects[oi].code[ci]) {
                add(oi, &rel, sections[&10], "CODE", location.address(rel.offset.try_into()?)?.try_into()?)?;
            }
        }
        for (&(oi, gi), (base, output_refs)) in self.globals.iter().zip(global_fields) {
            let object = &self.objects[oi];
            let input_refs = &object.global_refs[gi];
            ensure!(input_refs.len() == output_refs.len(), "global initializer operands changed");
            for rel in object.relocs(&object.defined_globals[gi]) {
                let shift: isize = input_refs
                    .iter()
                    .zip(&output_refs)
                    .filter(|(input, _)| input.end <= rel.offset)
                    .map(|(input, output)| (output.end - output.start) as isize - (input.end - input.start) as isize)
                    .sum();
                let offset = rel.offset.checked_add_signed(shift).context("global relocation offset overflow")?;
                add(oi, &rel, sections[&6], "GLOBAL", base + offset)?;
            }
        }
        for &(oi, di) in self.data {
            if self.objects[oi].data[di].relocs.is_empty() {
                continue;
            }
            let (segment, offset) = data_location(self.data_addrs[oi][di].expect("missing data address"))
                .context("missing relocated data segment")?;
            for rel in self.objects[oi].relocs(&self.objects[oi].data[di]) {
                add(
                    oi,
                    &rel,
                    sections[&11],
                    "DATA",
                    data_offsets[segment as usize] + usize::try_from(offset)? + rel.offset,
                )?;
            }
        }
        for (oi, object) in self.objects.iter().enumerate().filter(|(i, _)| self.active[*i]) {
            for input in &object.custom {
                if let Some(&base) = self.custom_offsets.get(&(oi, input.section)) {
                    for rel in object.relocs(&input.chunk) {
                        add(oi, &rel, custom_sections[&input.name], &input.name, base as usize + rel.offset)?;
                    }
                }
            }
        }
        for ((section, label), mut relocs) in groups {
            relocs.sort_by_key(|r| r.offset);
            custom(output, &format!("reloc.{label}"), &relocation_payload(section, &relocs)?);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn planned_code_matches_buffered_headers_and_keeps_error_order() {
        use std::sync::atomic::{AtomicBool, Ordering};
        let bodies: Vec<_> = (0..129).map(|i| vec![i as u8; [0, 1, 127, 128, 16383, 16384][i % 6]]).collect();
        let functions: Vec<_> = (0..bodies.len()).map(|i| (0, i)).collect();
        let prefix = b"existing count prefix".to_vec();
        let mut expected = prefix.clone();
        let mut ranges = Vec::new();
        for bytes in &bodies {
            blob(&mut expected, bytes);
            ranges.push(expected.len() - bytes.len()..expected.len());
        }
        for threads in [1, 2, 8] {
            let pool = rayon::ThreadPoolBuilder::new().num_threads(threads).build().unwrap();
            for pool in [None, Some(&pool)] {
                let mut output = prefix.clone();
                let in_pool = AtomicBool::new(false);
                code_bodies(
                    &mut output,
                    &functions,
                    expected.len(),
                    |(_, i)| Ok(ranges[i].clone()),
                    |(_, i), output| {
                        if rayon::current_thread_index().is_some() {
                            in_pool.store(true, Ordering::Relaxed);
                        }
                        output.copy_from_slice(&bodies[i]);
                        Ok(())
                    },
                    pool,
                )
                .unwrap();
                assert_eq!(output, expected);
                assert_eq!(in_pool.load(Ordering::Relaxed), pool.is_some() && threads > 1);

                let mut output = prefix.clone();
                let error = code_bodies(
                    &mut output,
                    &functions,
                    expected.len(),
                    |(_, i)| Ok(ranges[i].clone()),
                    |(_, i), _| {
                        if i == 0 {
                            std::thread::sleep(std::time::Duration::from_millis(1));
                            anyhow::bail!("first body");
                        }
                        anyhow::ensure!(i != bodies.len() - 1, "last body");
                        Ok(())
                    },
                    pool,
                )
                .unwrap_err();
                assert_eq!(error.to_string(), "first body");
            }
        }
    }

    #[test]
    fn planned_code_rejects_inconsistent_ranges() {
        assert!(code_bodies(&mut vec![], &[], 1, |_| unreachable!(), |_, _| unreachable!(), None).is_err());
        for (end, range) in [(3, 2..4), (3, 2..3), (3, 1..2)] {
            assert!(code_bodies(&mut vec![], &[(0, 0)], end, |_| Ok(range.clone()), |_, _| Ok(()), None).is_err());
        }
    }
}
