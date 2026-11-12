use bald_address_domains::FileOffset;
use bald_address_domains::Lma;
use bald_input_name::NameHashKeys;
use bald_layout_merge_types::OutputSection;
use bald_resolve_types::{Global, RejectedSymbols, Resolution};
use rustc_hash::FxHashMap;

pub fn resolution<'a>(keys: &'a NameHashKeys, globals: Vec<Global<'a>>) -> Resolution<'a> {
    Resolution {
        lld_symbol_ranks: Vec::new(),
        name_hash_keys: keys,
        globals,
        file_globals: Vec::new(),
        shards: Vec::new(),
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
        rejected_symbols: RejectedSymbols::default(),
        active_script_provides: Default::default(),
        inherited_version_nodes: None,
        original_script_defs: FxHashMap::default(),
        discarded_dynamic_sizes: Default::default(),
        excluded_visibility: None,
        undefined_assigned: Vec::new(),
        script_sections: None,
        cross_ref_sections: None,
        gc_parents: None,
        lazy_definitions: Vec::new(),
        lazy_default_versions: Vec::new(),
    }
}

pub fn section(name: &[u8], flags: u64, sh_type: u32, size: u64, align: u64, addr: u64) -> OutputSection {
    OutputSection {
        mbind_node: 0,
        name: name.into(),
        flags,
        sh_type,
        size,
        align,
        addr,
        lma: Lma::at_vma(addr),
        offset: FileOffset::new(0),
        inputs: bald_output_section_bits::HostedInputs::ORDINARY,
        script_command: None,
        entsize: 0,
        rank: 0,
        script_name_primary: true,
        backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
        script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
    }
}
