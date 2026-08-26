use std::path::PathBuf;

use bald_args_common::{IcfArg, Input};
use bald_args_elf::{
    Bsymbolic, BuildId, DebugCompress, HashStyle, Magic, MemtagMode, OrphanHandling, SectionOrder,
    UndefAction, Unresolved, ZFlags,
};

#[derive(Default)]
pub struct ParseState {
    pub input: InputState,
    pub common: CommonState,
    pub elf_layout: ElfLayoutState,
    pub elf_link: ElfLinkState,
    pub elf_dynamic: ElfDynamicState,
    pub diagnostics: DiagnosticsState,
    pub macho: MachoState,
    pub script: ScriptState,
    pub pe: PeState,
    pub optimization: OptimizationState,
    pub input_stack: Vec<SavedInputState>,
}

#[derive(Clone, Copy)]
pub struct SavedInputState {
    as_needed: bool,
    whole_archive: bool,
    link_static: bool,
    binary_format: bool,
    lazy_objects: bool,
}

impl ParseState {
    pub fn push_input_state(&mut self) {
        self.input_stack.push(SavedInputState {
            as_needed: self.input.as_needed,
            whole_archive: self.input.whole_archive,
            link_static: self.input.link_static,
            binary_format: self.input.binary_format,
            lazy_objects: self.input.lazy_objects,
        });
    }

    pub fn pop_input_state(&mut self) -> bool {
        let Some(saved) = self.input_stack.pop() else {
            return false;
        };
        self.input.as_needed = saved.as_needed;
        self.input.whole_archive = saved.whole_archive;
        self.input.link_static = saved.link_static;
        self.input.binary_format = saved.binary_format;
        self.input.lazy_objects = saved.lazy_objects;
        true
    }
}

#[derive(Default)]
pub struct InputState {
    pub inputs: Vec<Input>,
    pub lib_dirs: Vec<PathBuf>,
    pub framework_dirs: Vec<PathBuf>,
    pub as_needed: bool,
    pub whole_archive: bool,
    pub link_static: bool,
    pub binary_format: bool,
    pub lazy_objects: bool,
}

pub struct CommonState {
    pub output: PathBuf,
    pub entry: String,
    pub strip_all: bool,
    pub strip_debug: bool,
    pub stats: bool,
    pub fork: bool,
    pub threads: Option<usize>,
    pub icf: IcfArg,
    pub fatal_warnings: bool,
    pub dependency_file: Option<PathBuf>,
    pub no_warnings: bool,
    pub shared: bool,
    pub soname: Option<String>,
    pub rpath: Vec<String>,
    pub aux_hash: u64,
    pub aux_files: Vec<PathBuf>,
    pub time_trace: Option<PathBuf>,
    pub time_trace_on: bool,
    pub time_trace_granularity: u64,
    pub reproduce: Option<PathBuf>,
    pub init: Option<String>,
    pub map_file: Option<PathBuf>,
    pub trace: bool,
    pub image_base: Option<u64>,
    pub entry_explicit: bool,
    pub relocatable: bool,
}

pub struct ElfLayoutState {
    pub gc_sections: bool,
    pub static_mode: bool,
    pub dynamic_linker: String,
    pub pie: bool,
    pub build_id: Option<BuildId>,
    pub package_metadata: Option<String>,
    pub magic: Magic,
    pub unique: Option<String>,
    pub section_order: SectionOrder,
    pub compress_rules: Vec<(String, DebugCompress)>,
    pub symbol_order: Vec<Vec<u8>>,
    pub warn_symbol_ordering: bool,
    pub print_icf_sections: bool,
    pub keep_unique: Vec<String>,
    pub spare_program_headers: u64,
    pub rosegment: bool,
    pub eh_frame_hdr: bool,
    pub hash_style: HashStyle,
    pub compress_debug: DebugCompress,
    pub section_start: Vec<(String, u64)>,
}

pub struct ElfLinkState {
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    pub undef_action: UndefAction,
    pub allow_shlib_undefined: bool,
    pub just_symbols: Vec<String>,
    pub z: ZOptions,
    pub print_gc_sections: bool,
    pub orphan_handling: OrphanHandling,
    pub verbose: bool,
    pub gc_keep_exported: bool,
    pub ignore_unresolved: Vec<String>,
    pub export_dynamic: bool,
    pub sysroot: Option<PathBuf>,
    pub spare_dynamic_tags: u64,
    pub unresolved: Unresolved,
    pub fini: Option<String>,
    pub incremental: bool,
    pub force_common: bool,
    pub inhibit_common: bool,
    pub default_symver: bool,
    pub dependent_libraries: bool,
    pub gnu_unique: bool,
    pub no_cross_refs: Vec<(bool, Vec<Vec<u8>>)>,
    pub plugin: Option<String>,
    pub plugin_opts: Vec<String>,
}

pub struct ElfDynamicState {
    pub audit: Vec<String>,
    pub depaudit: Vec<String>,
    pub filter: Vec<String>,
    pub auxiliary: Vec<String>,
    pub version_script: Option<bald_version_script::VersionScript>,
    pub version_text: Vec<String>,
    pub dynamic_list: Option<bald_version_script::DynamicList>,
    pub dynamic_list_symbolic: bool,
    pub dynamic_data: bool,
    pub dynamic_list_explicit: bool,
    pub no_undefined_version: bool,
    pub wrap: Vec<String>,
    pub defsyms: Vec<(String, u64)>,
    pub defsym_aliases: Vec<(String, String)>,
    pub bsymbolic: Bsymbolic,
    pub undefined: Vec<String>,
    pub exclude_libs: Vec<String>,
    pub undefined_glob: Vec<String>,
}

pub struct DiagnosticsState {
    pub warn_execstack: bool,
    pub error_execstack: bool,
    pub warn_rwx_segments: bool,
    pub error_rwx_segments: bool,
    pub print_archive_stats: Option<PathBuf>,
    pub why_extract: Option<PathBuf>,
    pub print_symbol_counts: Option<PathBuf>,
    pub gdb_index: bool,
    pub separate_debug_file: Option<PathBuf>,
    pub separate_debug_on: bool,
    pub print_map: bool,
    pub why_live: Vec<String>,
    pub error_limit: usize,
    pub save_temps: bool,
    pub print_symbol_order: Option<PathBuf>,
    pub trace_symbols: Vec<String>,
    pub cref: bool,
}

pub struct MachoState {
    pub arch: Option<String>,
    pub dead_strip: bool,
    pub bundle: bool,
    pub objc_load: bool,
    pub discard_locals: bool,
    pub undefined_dynamic: bool,
    pub flat_namespace: bool,
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    pub dependency_info: Option<PathBuf>,
    pub sectcreate: Vec<(String, String, PathBuf)>,
    pub sectalign: Vec<(String, String, u32)>,
    pub segprot: Vec<(String, i32, i32)>,
    pub aliases: Vec<(String, String)>,
    pub lto_library: Option<PathBuf>,
    pub unexported_symbols: Option<Vec<String>>,
    pub order_file: Option<Vec<String>>,
    pub headerpad: Option<u64>,
    pub headerpad_max: bool,
    pub no_fixup_chains: bool,
    pub ignore_optimization_hints: bool,
    pub exported_symbols: Option<Vec<String>>,
    pub syslibroot: Option<PathBuf>,
    pub platform_version: (u32, u32, u32),
    pub why_load: bool,
}

#[derive(Default)]
pub struct ScriptState {
    pub script_sections: Option<std::sync::Arc<bald_script_sections::Sections>>,
    pub script_format: Option<String>,
    pub startup_file: Option<String>,
    pub output_from_script: Option<String>,
    pub script_entry: Option<String>,
}

pub struct PeState {
    pub subsystem: Option<String>,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub os_version: (u16, u16),
    pub image_version: (u16, u16),
    pub subsystem_version: (u16, u16),
    pub file_alignment: u32,
    pub section_alignment: u32,
    pub pdb: Option<PathBuf>,
    pub out_implib: Option<PathBuf>,
    pub output_def: Option<PathBuf>,
    pub export_all_symbols: bool,
    pub exports: Vec<String>,
    pub definitions: Vec<PathBuf>,
    pub large_address_aware: bool,
    pub no_default_libraries: bool,
}

pub struct OptimizationState {
    pub unique_orphans: bool,
    pub relax: bool,
    pub relax_gp: bool,
    pub remap_inputs: Vec<(String, String)>,
    pub android_relr_tags: bool,
    pub memtag_mode: Option<MemtagMode>,
    pub memtag_heap: bool,
    pub memtag_stack: bool,
    pub execute_only: bool,
    pub call_graph_profile_sort: bool,
    pub call_graph_order: Vec<(String, String, u64)>,
    pub oformat_binary: bool,
    pub print_memory_usage: bool,
    pub check_sections: bool,
    pub emit_relocs: bool,
}

impl Default for CommonState {
    fn default() -> Self {
        Self {
            output: PathBuf::from("a.out"),
            entry: String::from("_start"),
            strip_all: false,
            strip_debug: false,
            stats: false,
            fork: true,
            threads: None,
            icf: IcfArg::None,
            fatal_warnings: false,
            dependency_file: None,
            no_warnings: false,
            shared: false,
            soname: None,
            rpath: Vec::new(),
            aux_hash: 0,
            aux_files: Vec::new(),
            time_trace: None,
            time_trace_on: false,
            time_trace_granularity: 500,
            reproduce: None,
            init: None,
            map_file: None,
            trace: false,
            image_base: None,
            entry_explicit: false,
            relocatable: false,
        }
    }
}

impl Default for ElfLayoutState {
    fn default() -> Self {
        Self {
            gc_sections: false,
            static_mode: false,
            dynamic_linker: String::from("/lib64/ld-linux-x86-64.so.2"),
            pie: false,
            build_id: None,
            package_metadata: None,
            magic: Magic::default(),
            unique: None,
            section_order: SectionOrder::Input,
            compress_rules: Vec::new(),
            symbol_order: Vec::new(),
            warn_symbol_ordering: false,
            print_icf_sections: false,
            keep_unique: Vec::new(),
            spare_program_headers: 0,
            rosegment: true,
            eh_frame_hdr: true,
            hash_style: HashStyle::Both,
            compress_debug: DebugCompress::None,
            section_start: Vec::new(),
        }
    }
}

impl Default for ElfLinkState {
    fn default() -> Self {
        Self {
            retain_symbols: None,
            undef_action: UndefAction::default(),
            allow_shlib_undefined: false,
            just_symbols: Vec::new(),
            z: ZOptions::default(),
            print_gc_sections: false,
            orphan_handling: OrphanHandling::default(),
            verbose: false,
            gc_keep_exported: false,
            ignore_unresolved: Vec::new(),
            export_dynamic: false,
            sysroot: None,
            spare_dynamic_tags: 5,
            unresolved: Unresolved::Default,
            fini: None,
            incremental: false,
            force_common: false,
            inhibit_common: false,
            default_symver: false,
            dependent_libraries: true,
            gnu_unique: true,
            no_cross_refs: Vec::new(),
            plugin: None,
            plugin_opts: Vec::new(),
        }
    }
}

impl Default for ElfDynamicState {
    fn default() -> Self {
        Self {
            audit: Vec::new(),
            depaudit: Vec::new(),
            filter: Vec::new(),
            auxiliary: Vec::new(),
            version_script: None,
            version_text: Vec::new(),
            dynamic_list: None,
            dynamic_list_symbolic: false,
            dynamic_data: false,
            dynamic_list_explicit: false,
            no_undefined_version: false,
            wrap: Vec::new(),
            defsyms: Vec::new(),
            defsym_aliases: Vec::new(),
            bsymbolic: Bsymbolic::Off,
            undefined: Vec::new(),
            exclude_libs: Vec::new(),
            undefined_glob: Vec::new(),
        }
    }
}

impl Default for DiagnosticsState {
    fn default() -> Self {
        Self {
            warn_execstack: true,
            error_execstack: false,
            warn_rwx_segments: true,
            error_rwx_segments: false,
            print_archive_stats: None,
            why_extract: None,
            print_symbol_counts: None,
            gdb_index: false,
            separate_debug_file: None,
            separate_debug_on: false,
            print_map: false,
            why_live: Vec::new(),
            error_limit: 20,
            save_temps: false,
            print_symbol_order: None,
            trace_symbols: Vec::new(),
            cref: false,
        }
    }
}

impl Default for MachoState {
    fn default() -> Self {
        Self {
            arch: None,
            dead_strip: false,
            bundle: false,
            objc_load: false,
            discard_locals: false,
            undefined_dynamic: false,
            flat_namespace: false,
            compatibility_version: None,
            current_version: None,
            dependency_info: None,
            sectcreate: Vec::new(),
            sectalign: Vec::new(),
            segprot: Vec::new(),
            aliases: Vec::new(),
            lto_library: None,
            unexported_symbols: None,
            order_file: None,
            headerpad: None,
            headerpad_max: false,
            no_fixup_chains: false,
            ignore_optimization_hints: false,
            exported_symbols: None,
            syslibroot: None,
            platform_version: (1, 11 << 16, 11 << 16),
            why_load: false,
        }
    }
}

impl Default for PeState {
    fn default() -> Self {
        Self {
            subsystem: None,
            stack_reserve: 0x10_0000,
            stack_commit: 0x1000,
            heap_reserve: 0x10_0000,
            heap_commit: 0x1000,
            os_version: (6, 0),
            image_version: (0, 0),
            subsystem_version: (6, 0),
            file_alignment: 0x200,
            section_alignment: 0x1000,
            pdb: None,
            out_implib: None,
            output_def: None,
            export_all_symbols: false,
            exports: Vec::new(),
            definitions: Vec::new(),
            large_address_aware: true,
            no_default_libraries: false,
        }
    }
}

impl Default for OptimizationState {
    fn default() -> Self {
        Self {
            unique_orphans: false,
            relax: true,
            relax_gp: true,
            remap_inputs: Vec::new(),
            android_relr_tags: false,
            memtag_mode: None,
            memtag_heap: false,
            memtag_stack: false,
            execute_only: false,
            call_graph_profile_sort: true,
            call_graph_order: Vec::new(),
            oformat_binary: false,
            print_memory_usage: false,
            check_sections: true,
            emit_relocs: false,
        }
    }
}

pub struct ZOptions {
    pub execstack: Option<bool>,
    pub relro: bool,
    pub now: bool,
    pub pack_relative_relocs: bool,
    pub no_undefined: bool,
    pub allow_multiple_def: bool,
    pub max_page_size: Option<u64>,
    pub no_section_headers: bool,
    pub flags: ZFlags,
}

impl Default for ZOptions {
    fn default() -> Self {
        Self {
            execstack: None,
            relro: true,
            now: false,
            pack_relative_relocs: false,
            no_undefined: false,
            allow_multiple_def: false,
            max_page_size: None,
            no_section_headers: false,
            flags: ZFlags::default(),
        }
    }
}
