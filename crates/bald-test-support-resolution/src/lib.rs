//! Symbol-resolution fixtures for crate-level tests and benchmarks.
use bald_input_name::NameHashKeys;
use bald_resolve_types::{Global, Resolution};

/// A resolution holding only `globals`: no shards, histories, aliases or
/// script state. Tests that intern names supply shards with struct update
/// syntax.
pub fn empty_resolution<'a>(keys: &'a NameHashKeys, globals: Vec<Global<'a>>) -> Resolution<'a> {
    Resolution {
        lld_symbol_ranks: Vec::new(),
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
        name_hash_keys: keys,
        globals,
        file_globals: Vec::new(),
        shards: bald_resolve_types::NameIndex::new(Vec::new(), None),
        start_stop_defined: Vec::new(),
        start_stop_renamed: Vec::new(),
        linker_aliases: Vec::new(),
        defsym_aliases: Vec::new(),
        has_common: false,
        undefined: Vec::new(),
        undefined_tail: 0,
        positional_history: Vec::new(),
        strong_dynamic_references: Vec::new(),
        absolute_assigned: Vec::new(),
        fixed_assigned: Vec::new(),
        moving_absolute_assigned: Vec::new(),
        script_symbols: Vec::new(),
        dso_name_globals: Vec::new(),
        rejected_symbols: Default::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: Default::default(),
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: None,
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        gc_parents: None,
    }
}
