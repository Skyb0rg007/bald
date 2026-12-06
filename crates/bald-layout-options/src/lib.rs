use bald_elf_types::Arch;

/// Non-command-line layout controls snapshotted at process entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tuning {
    pub aarch64_branch_range: i64,
}

impl Default for Tuning {
    fn default() -> Self {
        Self { aarch64_branch_range: 1 << 27 }
    }
}

/// Target identity and architecture-specific layout policy.
pub struct TargetOptions {
    pub aarch64_branch_range: i64,
    pub arch: Arch,
    pub output_machine: u16,
    pub e_flags: u32,
    pub osabi: u8,
    pub x86_call_nop: bald_args_elf::CallNop,
    pub x86_no_reloc_overflow: bool,
    pub arm: bald_args_elf::ArmOptions,
    pub no_warn_mismatch: bool,
    /// Placement uses the effective maximum; only an explicit maximum raises
    /// the advertised LOAD alignment independently of natural section alignment.
    pub max_page_size_explicit: bool,
    pub page_size: u64,
    pub common_page_size: u64,
    pub relax: bool,
    pub ppc64_power10_stubs: bool,
    pub relax_gp: bool,
    pub branch_to_branch: bool,
    /// `-O2`: ld.lld tail-merges strings (GNU ld always does under a script).
    pub tail_merge_strings: bool,
    pub optimize_bb_jumps: bool,
    /// AArch64 Cortex-A53 errata to work around.
    pub errata: bald_aarch64_errata_types::Errata,
}

#[cfg(target_pointer_width = "64")]
const _: () = assert!(std::mem::size_of::<TargetOptions>() == 64);

/// Whole-image and program-header policy.
pub struct ImageOptions<'a> {
    /// Told where the file's section data ends as soon as a layout knows,
    /// so that preparing a fresh output can reach the end of the image.
    pub data_end: Option<&'a (dyn Fn(u64) + Sync)>,
    pub noinhibit_exec: bool,
    pub entry: &'a [u8],
    /// `--thumb-entry`: set the entry address's Thumb bit.
    pub thumb_entry: bool,
    /// Whether a missing entry symbol deserves ld's warning: one `-e` or
    /// `ENTRY` named, or the `_start` of the default script.
    pub entry_warning: bool,
    pub pie: bool,
    pub execstack: Option<bool>,
    /// The input GNU ld blames for an executable stack it implied from a
    /// missing `.note.GNU-stack`.
    pub missing_stack_note: Option<&'a str>,
    /// `--just-symbols` files.
    pub just_symbols: &'a [String],
    pub build_id: Option<&'a bald_args_elf::BuildId>,
    pub package_metadata: Option<&'a str>,
    pub no_section_headers: bool,
    pub magic: bald_args_elf::Magic,
    pub rosegment: bool,
    pub spare_program_headers: u64,
    /// A raw image (`--oformat binary` and the like): no headers are loaded,
    /// so the first section starts at the image base, as in GNU ld.
    pub headerless: bool,
    pub memtag: bald_args_elf_formats::Memtag,
    pub cet: bald_args_elf::CetOptions,
    pub property_stack_size: u64,
    pub memory_seal: Option<bool>,
    pub execute_only: bool,
    /// PT_GNU_STACK's p_memsz (`-z stack-size`), or no header (`-z nognustack`).
    pub gnu_stack: Option<u64>,
    pub s390_pgste: bool,
    /// `-z dead-reloc-in-nonalloc=GLOB=VALUE` rules, in order.
    pub dead_reloc: &'a [(String, u64)],
    pub shared: bool,
    pub incremental: bool,
    /// With `incremental`: each `.text` section sits in a slot to grow in.
    pub slots: bool,
    pub relocatable: bool,
    pub image_base: Option<u64>,
    pub check_sections: bool,
    pub control: &'a bald_layout_control::LayoutControl,
}

/// Input-section selection, ordering, and output-section representation.
pub struct SectionOptions<'a> {
    pub section_order: bald_args_elf::SectionOrder,
    pub unique: Option<bald_symbol_pattern::Pattern>,
    pub balanced_order: &'a bald_balanced_order_types::BalancedOrder,
    pub call_graph_profile_sort: bald_call_graph_types::CallGraphProfileSort,
    pub call_graph_order: &'a [bald_call_graph_types::NamedCallGraphEdge],
    pub print_symbol_order: Option<&'a std::path::Path>,
    pub compress_debug: bald_args_elf::DebugCompress,
    pub compress_sections: Vec<(bald_symbol_pattern::Pattern, bald_args_elf::DebugCompress)>,
    pub strip_debug: bool,
    pub strip_debug_gdb: bool,
    /// `--gdb-index` reads GNU pubnames/pubtypes directly from inputs.
    pub omit_gnu_pubnames: bool,
    pub strip_all: bool,
    pub discard_locals: bool,
    pub temporaries: bald_args_common::Temporaries,
    /// `-z unique-symbol`: number every local's name (`foo.0`, `foo.1`).
    pub unique_locals: bool,
    pub gc_sections: bool,
    pub unique_orphans: bool,
    pub emit_relocs: bool,
    pub eh_frame_hdr: bool,
    pub no_ld_generated_unwind_info: bool,
    /// `--zero-to-bss`, `--relocatable-merge-sections`, `--discard-section`.
    pub zero_to_bss: bool,
    pub relocatable_merge_sections: bool,
    pub merge_sections: bool,
    pub discard_sections: &'a [String],
}

/// Runtime-loader metadata and dynamic-dependency policy.
pub struct DynamicOptions<'a> {
    pub no_combreloc: bool,
    pub undefined_glob: &'a [String],
    pub required_providers: Option<&'a std::sync::Mutex<Vec<bald_input_types::DsoId>>>,
    pub interp: &'a str,
    /// `-dynamic-linker` named `interp` (see `DynamicOutputOptions`).
    pub interp_given: bool,
    pub android_relr_tags: bool,
    pub dt_flags_1: u64,
    /// DT_GNU_FLAGS_1; zero writes no tag.
    pub gnu_flags_1: u64,
    pub dt_flags: u64,
    /// `-z text` (the default; `-z notext` clears it): refuse dynamic
    /// relocations against read-only sections.
    pub text: bool,
    pub no_copy_reloc: bool,
    /// `-z rodynamic`: a read-only `.dynamic`.
    pub rodynamic: bool,
    pub relro: bool,
    pub now: bool,
    pub pack_relative_relocs: bool,
    pub pack_relative_relocs_glibc: bool,
    pub android_packed_relocs: bool,
    pub mark_plt: bool,
    pub hash_style: bald_args_elf::HashStyle,
    pub file_input_indices: &'a [usize],
    pub dso_input_indices: &'a [usize],
    pub positional_input_order: bool,
    pub unresolved: bald_args_elf::Unresolved,
    pub undef_action: bald_args_elf::UndefAction,
    pub no_undefined: bool,
    pub allow_shlib_undefined: bool,
    /// ld.lld's exports: an executable exports what any shared library on
    /// the line references, kept or dropped (GNU ld only kept ones').
    pub lld_exports: bool,
    /// The libraries GNU ld loads for the DT_NEEDED of those on the line.
    pub needed: &'a bald_layout_dyn_common::needed::NeededLibraries<'a>,
    pub soname: Option<&'a str>,
    pub export_dynamic: bool,
    pub rpath: Option<&'a str>,
    pub legacy_rpath: bool,
    pub audit: Option<String>,
    pub depaudit: Option<String>,
    pub filter: &'a [String],
    pub auxiliary: &'a [String],
    pub spare_dynamic_tags: u64,
    pub output_basename: &'a str,
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
}

/// Static and dynamic symbol-table policy.
pub struct SymbolOptions<'a> {
    pub ignore_data_address_equality: bool,
    pub ignore_function_address_equality: bool,
    pub retain_symbols: Option<&'a [Vec<u8>]>,
    pub symbol_order: &'a [Vec<u8>],
    pub section_ordering: &'a [Vec<u8>],
    pub section_ordering_script: Option<&'a bald_script_sections::Sections>,
    pub warn_symbol_ordering: bool,
    pub gnu_unique: bool,
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    pub dynamic_list_symbolic: bool,
    pub dynamic_data: bool,
    pub no_undefined_version: bool,
    pub bsymbolic: bald_args_elf::Bsymbolic,
    pub excluded_lto_symbols: &'a rustc_hash::FxHashSet<Vec<u8>>,
    pub exclude_libs: &'a [String],
    /// `-z [no]dynamic-undefined-weak`; None leaves weak undefineds to the
    /// loader whenever there is one.
    pub dynamic_undefined_weak: Option<bool>,
    /// Each object's parse classified its definitions under `version_script`
    /// and the classes are current.
    pub parsed_version_classes: bool,
}

/// Linker-script controls that alter section assignment.
pub struct ScriptOptions<'a> {
    /// Retain assignment ownership for relocation restrictions.
    pub no_cross_refs: bool,
    pub early_defined: Option<&'a Vec<bald_script_early::Defined>>,
    pub orphan_handling: bald_args_elf::OrphanHandling,
    pub section_start: &'a [(String, u64)],
    pub sections: Option<&'a bald_script_sections::Sections>,
    pub force_common: bool,
    pub force_group_allocation: bool,
    pub sort_common: bald_args_elf::SortCommon,
}

/// Output-shaping options passed to layout (mostly derived from CLI flags).
pub struct Options<'a> {
    pub stats: bool,
    pub target: TargetOptions,
    pub image: ImageOptions<'a>,
    pub sections: SectionOptions<'a>,
    pub dynamic: DynamicOptions<'a>,
    pub symbols: SymbolOptions<'a>,
    pub script: ScriptOptions<'a>,
}
