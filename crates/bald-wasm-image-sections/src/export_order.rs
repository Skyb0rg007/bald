//! wasm-ld lists exports in its symbol table's order: the memory, then the
//! linker's early synthetics, every name in the order the inputs first
//! mention it (including a legacy input's implicit table), the optional linker
//! symbols, memory's initialization flag, section bounds, and writer functions.
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
use hashbrown::HashMap;

pub struct ExportOrder<'a> {
    early: Vec<&'static str>,
    first_seen: HashMap<&'a str, (usize, usize)>,
    sections: HashMap<&'a str, usize>,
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
const WRITER: [&str; 6] = [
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
            return Self { early, first_seen, sections: HashMap::new() };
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
        Self { early, first_seen, sections: HashMap::new() }
    }

    /// The layout already groups live chunks in output-segment order. Visit
    /// it only for links exporting bounds; repeated chunks share one rank.
    pub fn section_order(&mut self, sections: impl Iterator<Item = &'a str>) {
        for section in sections {
            let rank = self.sections.len();
            self.sections.entry(section).or_insert(rank);
        }
    }

    /// The sort key of an export of the symbol `name`.
    pub fn rank(&self, name: &str) -> (u8, usize, usize) {
        if let Some(i) = self.early.iter().position(|n| *n == name) {
            (1, i, 0)
        } else if let Some(&(oi, si)) = self.first_seen.get(name) {
            (2, oi, si)
        } else if name == "__indirect_function_table" {
            // A table made solely for export follows the optional symbols.
            // Input references and legacy implicit tables were ranked above.
            (3, OPTIONAL.len(), 0)
        } else if let Some(i) = OPTIONAL.iter().position(|n| *n == name) {
            (3, i, 0)
        } else if name == "__wasm_init_memory_flag" {
            (4, 0, 0)
        } else if let Some((section, stop)) = name
            .strip_prefix("__start_")
            .map(|section| (section, 0))
            .or_else(|| name.strip_prefix("__stop_").map(|section| (section, 1)))
        {
            (5, self.sections.get(section).copied().unwrap_or(usize::MAX), stop)
        } else if let Some(i) = WRITER.iter().position(|n| *n == name) {
            (6, i, 0)
        } else {
            (7, 0, 0)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_wasm_object::object::{Import, Symbol};

    fn symbol(name: &'static str, kind: u8) -> Symbol<'static> {
        Symbol { name, kind, flags: 0, index: 0, offset: 0, size: 0, alignment: 0 }
    }

    #[test]
    fn bounds_follow_live_segment_order_with_adjacent_endpoints() {
        let mut order = ExportOrder::new(&Options::default(), &[], &[], true);
        order.section_order(["zz_sec", "zz_sec", "mm_sec", "aa_sec"].into_iter());
        let mut names =
            ["__stop_aa_sec", "__start_aa_sec", "__stop_mm_sec", "__stop_zz_sec", "__start_mm_sec", "__start_zz_sec"];
        names.sort_by_key(|name| order.rank(name));
        assert_eq!(
            names,
            ["__start_zz_sec", "__stop_zz_sec", "__start_mm_sec", "__stop_mm_sec", "__start_aa_sec", "__stop_aa_sec",]
        );
        assert_eq!(order.sections.len(), 3);
        assert!(order.rank("__tls_base") < order.rank(names[0]));
    }

    #[test]
    fn only_linker_made_table_follows_optional_symbols() {
        let opts = Options { export_table: true, ..Options::default() };
        let native = Object { symbols: vec![symbol("go", 0)], ..Object::default() };
        let order = ExportOrder::new(&opts, &[native], &[true], true);
        assert!(order.rank("go") < order.rank("__heap_base"));
        assert!(order.rank("__heap_base") < order.rank("__indirect_function_table"));
        assert!(order.rank("__tls_base") < order.rank("__indirect_function_table"));
        assert!(order.rank("__indirect_function_table") < order.rank("__start_items"));

        for modern in [false, true] {
            let object = Object {
                symbols: if modern {
                    vec![symbol("go", 0), symbol("__indirect_function_table", 5)]
                } else {
                    vec![symbol("go", 0)]
                },
                tables: vec![Import { module: "env", name: "__indirect_function_table", ty: 0 }],
                ..Object::default()
            };
            let objects = [object];
            let order = ExportOrder::new(&opts, &objects, &[true], true);
            assert!(order.rank("go") < order.rank("__indirect_function_table"));
            assert!(order.rank("__indirect_function_table") < order.rank("__heap_base"));
        }
    }

    #[test]
    fn input_bound_definition_keeps_its_input_position() {
        let objects = [Object { symbols: vec![symbol("__stop_aa_sec", 1), symbol("go", 0)], ..Object::default() }];
        let mut order = ExportOrder::new(&Options::default(), &objects, &[true], true);
        order.section_order(["zz_sec", "aa_sec"].into_iter());
        assert!(order.rank("__stop_aa_sec") < order.rank("go"));
        assert!(order.rank("go") < order.rank("__start_zz_sec"));
    }

    #[test]
    fn memory_flag_precedes_generated_bounds_but_not_input_definitions() {
        let objects = [Object { symbols: vec![symbol("__stop_input", 1)], ..Object::default() }];
        let mut order = ExportOrder::new(&Options::default(), &objects, &[true], true);
        order.section_order(["zz_sec", "aa_sec"].into_iter());
        let flag = order.rank("__wasm_init_memory_flag");
        assert!(order.rank("__stop_input") < flag);
        assert!(order.rank("__wasm_first_page_end") < flag);
        assert!(flag < order.rank("__start_zz_sec"));
        assert!(order.rank("__stop_aa_sec") < order.rank("__wasm_init_memory"));
    }
}
