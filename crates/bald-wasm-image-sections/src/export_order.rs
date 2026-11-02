//! wasm-ld lists exports in its symbol table's order: the memory, then the
//! linker's early synthetics, every name in the order the inputs first
//! mention it (including a legacy input's implicit table), the optional linker symbols, and
//! the functions and data the writer makes last.
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use hashbrown::HashMap;

pub struct ExportOrder<'a> {
    early: Vec<&'static str>,
    first_seen: HashMap<&'a str, (usize, usize)>,
}

/// Made after the inputs, when nothing refers to them first.
const OPTIONAL: [&str; 13] = [
    "__dso_handle",
    "__data_end",
    "__rodata_start",
    "__rodata_end",
    "__stack_low",
    "__stack_high",
    "__global_base",
    "__heap_base",
    "__heap_end",
    "__memory_base",
    "__table_base",
    "__wasm_first_page_end",
    "__tls_base",
];
/// Made by the writer, in its order.
const WRITER: [&str; 7] = [
    "__wasm_init_memory_flag",
    "__wasm_apply_data_relocs",
    "__wasm_init_memory",
    "__wasm_apply_global_tls_relocs",
    "__wasm_apply_tls_relocs",
    "__wasm_apply_global_relocs",
    "__wasm_start",
];

impl<'a> ExportOrder<'a> {
    pub fn new(opts: &Options, objects: &[Object<'a>], active: &[bool], needs_input_order: bool) -> Self {
        let mut early = vec!["__wasm_call_ctors"];
        if !opts.pic() {
            early.push(opts.stack_pointer_name());
        }
        if opts.multithreaded() {
            early.extend([opts.tls_base_name(), "__tls_size", "__tls_align", "__wasm_init_tls"]);
        }
        let mut first_seen = HashMap::new();
        // One non-memory export has no relative symbol order to recover.
        // Avoid scanning and hashing every input name on that common path.
        if !needs_input_order {
            return Self { early, first_seen };
        }
        let replayed = objects.iter().any(|object| !object.symbol_ranks.is_empty());
        for (oi, object) in objects.iter().enumerate() {
            if !active[oi] || object.name.starts_with("<linker-") {
                continue;
            }
            for (si, s) in object.symbols.iter().enumerate().filter(|(_, s)| !s.local()) {
                let entry = first_seen.entry(bald_wasm_wrap::wrap::output_name(opts, s.name));
                if replayed {
                    let rank = object.symbol_rank(oi, si);
                    entry.and_modify(|old| *old = std::cmp::min(*old, rank)).or_insert(rank);
                } else {
                    entry.or_insert((oi, si));
                }
            }
            // Reading a legacy object creates the ABI table after that
            // object's symbols, before the next input is read. Modern
            // objects already carry the table symbol at its real position.
            if (opts.export_table || opts.export_all)
                && (replayed || !first_seen.contains_key("__indirect_function_table"))
                && object.tables.iter().any(|table| table.name == "__indirect_function_table")
                && !object.symbols.iter().any(|symbol| symbol.kind == 5)
            {
                let rank = if replayed { object.implicit_table_rank(oi) } else { (oi, object.symbols.len()) };
                first_seen
                    .entry("__indirect_function_table")
                    .and_modify(|old| *old = std::cmp::min(*old, rank))
                    .or_insert(rank);
            }
        }
        Self { early, first_seen }
    }

    /// The sort key of an export of the symbol `name`.
    pub fn rank(&self, name: &str) -> (u8, usize, usize) {
        if let Some(i) = self.early.iter().position(|n| *n == name) {
            (1, i, 0)
        } else if let Some(&(oi, si)) = self.first_seen.get(name) {
            (2, oi, si)
        } else if name == "__indirect_function_table" {
            // Made right after the inputs.
            (2, usize::MAX, 0)
        } else if let Some(i) = OPTIONAL.iter().position(|n| *n == name) {
            (3, i, 0)
        } else if name.starts_with("__start_") || name.starts_with("__stop_") {
            (3, OPTIONAL.len(), 0)
        } else if let Some(i) = WRITER.iter().position(|n| *n == name) {
            (5, i, 0)
        } else {
            (6, 0, 0)
        }
    }
}
