//! Output-shaping options consumed by layout.

use bald_elf::Arch;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum BinPath {
    Automatic,
    Serial,
    Parallel,
}

/// Non-command-line layout controls snapshotted at process entry.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Tuning {
    pub bin_path: BinPath,
    pub aarch64_branch_range: i64,
}

impl Default for Tuning {
    fn default() -> Self {
        Self {
            bin_path: BinPath::Automatic,
            aarch64_branch_range: 1 << 27,
        }
    }
}

/// Output-shaping options passed to layout (mostly derived from CLI flags).
pub struct Options<'a> {
    pub bin_path: BinPath,
    pub aarch64_branch_range: i64,
    /// Target architecture, inferred from the input objects.
    pub arch: Arch,
    /// Processor-specific ELF header flags, taken from the input objects.
    pub e_flags: u32,
    /// The output claims the GNU ABI (some input did).
    pub gnu_osabi: bool,
    pub entry: &'a str,
    pub interp: &'a str,
    pub pie: bool,
    pub execstack: Option<bool>,
    pub build_id: Option<bald_args_elf::BuildId>,
    /// --package-metadata=JSON: the .note.package payload.
    pub package_metadata: Option<String>,
    /// --retain-symbols-file: the only names `.symtab` keeps.
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    /// -z nosectionheader: emit no section header table.
    pub no_section_headers: bool,
    /// `-N`/`-n`: one compact LOAD segment instead of page-separated ones.
    pub magic: bald_args_elf::Magic,
    /// `--no-rosegment`: read-only data shares the executable segment
    /// instead of taking one of its own.
    pub rosegment: bool,
    /// `--spare-program-headers=N`: unused PT_NULL entries left at the end
    /// of the program header table.
    pub spare_program_headers: u64,
    /// `--reverse-sections`/`--shuffle-sections`: disturb the order of input
    /// sections within their output section.
    pub section_order: bald_args_elf::SectionOrder,
    /// `--unique=PATTERN`: input sections matching this get an output
    /// section each, rather than being merged by name.
    pub unique: Option<bald_version_script::Pattern>,
    /// `--symbol-ordering-file`: sections defining these symbols go first in
    /// their output section, in this order.
    pub symbol_order: Vec<Vec<u8>>,
    pub warn_symbol_ordering: bool,
    /// `--call-graph-profile-sort` and `--call-graph-ordering-file`.
    /// `--android-memtag-*`: the note's descriptor, or None for no note.
    pub memtag_mode: Option<bald_args_elf::MemtagMode>,
    pub memtag_heap: bool,
    pub memtag_stack: bool,
    /// `--use-android-relr-tags`: Android's spelling of the RELR tags.
    pub android_relr_tags: bool,
    /// `--no-gnu-unique`: write STB_GNU_UNIQUE as STB_GLOBAL.
    pub gnu_unique: bool,
    /// `--execute-only`: the text segment is not readable.
    pub execute_only: bool,
    pub call_graph_profile_sort: bool,
    pub call_graph_order: Vec<(String, String, u64)>,
    /// `--print-symbol-order`: where to write the order that came out.
    pub print_symbol_order: Option<std::path::PathBuf>,
    /// `--orphan-handling`: what a section the script never named does.
    pub orphan_handling: bald_args_elf::OrphanHandling,
    /// DT_FLAGS_1/DT_FLAGS bits and the stack size requested by `-z`.
    pub dt_flags_1: u64,
    pub dt_flags: u64,
    pub stack_size: Option<u64>,
    pub relro: bool,
    pub now: bool,
    pub pack_relative_relocs: bool,
    pub hash_style: bald_args_elf::HashStyle,
    /// Out-of-band size hint (bytes) for `.relr.dyn`, threaded through layout
    /// without perturbing the hot-path signatures. 0 on pass 1 (the section is
    /// sized to nothing); pass 2 sets it to the exact encoded size. See
    /// `bald_layout::compute`. Atomic so `Options` stays `Sync` (it is shared
    /// across threads during concurrent pre-layout).
    pub relr_hint: std::sync::atomic::AtomicU64,
    /// Compress output `.debug_*` sections (SHF_COMPRESSED zlib/zstd).
    pub compress_debug: bald_args_elf::DebugCompress,
    /// `--compress-sections=<glob>=<scheme>`: the general form, for any
    /// non-allocated output section. Later rules win over earlier ones, and
    /// over `--compress-debug-sections`.
    pub compress_sections: Vec<(bald_version_script::Pattern, bald_args_elf::DebugCompress)>,
    pub shared: bool,
    /// Original flattened-input ordinal for each entry in `files` and
    /// `dsos`. The materializer splits those kinds for downstream locality;
    /// dynamic dependency selection merges their positions logically again.
    pub file_input_indices: &'a [usize],
    pub dso_input_indices: &'a [usize],
    /// A linker plugin replaces IR inputs with generated objects at the end
    /// of the materialized list, so their original positions are unavailable.
    /// Such links retain the conservative all-regular-input behavior.
    pub positional_input_order: bool,
    pub unresolved: bald_args_elf::Unresolved,
    pub no_undefined: bool,
    /// `--allow-shlib-undefined`: retained DSOs may leave strong imports for
    /// the runtime dependency graph to satisfy.
    pub allow_shlib_undefined: bool,
    pub soname: Option<&'a str>,
    /// Export all defined globals from an executable's dynsym (-E).
    pub export_dynamic: bool,
    /// Colon-separated DT_RUNPATH loader search paths (-rpath).
    pub rpath: Option<&'a str>,
    /// `--audit`/`--depaudit` (colon-joined, as the tags carry them) and the
    /// `--filter`/`--auxiliary` names.
    pub audit: Option<String>,
    pub depaudit: Option<String>,
    pub filter: &'a [String],
    pub auxiliary: &'a [String],
    /// --version-script: export filtering + symbol version assignment.
    pub version_script: Option<&'a bald_version_script::VersionScript>,
    /// --dynamic-list / --export-dynamic-symbol and their variants: the
    /// symbols an executable adds to .dynsym, and the ones a shared library
    /// keeps interposable under symbolic binding.
    pub dynamic_list: Option<&'a bald_version_script::DynamicList>,
    /// A --dynamic-list* option was given: a shared library binds every
    /// unlisted export directly, as under -Bsymbolic.
    pub dynamic_list_symbolic: bool,
    /// Data symbols count as listed (--dynamic-list-data, or the implicit
    /// rule -Bsymbolic-functions carries when no explicit list replaces it).
    pub dynamic_data: bool,
    pub no_undefined_version: bool,
    /// --spare-dynamic-tags=N: DT_NULL slots reserved past the terminator.
    pub spare_dynamic_tags: u64,
    /// --section-start / -Ttext: explicit addresses, by output section name.
    pub section_start: &'a [(String, u64)],
    pub eh_frame_hdr: bool,
    /// Output file's base name — the base (filename) version's name when a
    /// version script defines versions and no -soname was given.
    pub output_basename: &'a str,
    /// Drop .debug_* input sections (-S/--strip-debug, implied by -s).
    pub strip_debug: bool,
    /// Omit the static symbol and string tables entirely (-s).
    pub strip_all: bool,
    /// Keep the static symbol table, but omit ordinary local symbols (-x).
    pub discard_locals: bool,
    /// `--gc-sections`: allocated SHF_MERGE sections are collected at
    /// fragment granularity after ordinary input-section liveness settles.
    pub gc_sections: bool,
    /// --incremental: pad every .text-class section's slot with growth
    /// slack so a future size-drifting edit can be patched in place.
    /// Costs output size; the padding rule is deterministic, so repeated
    /// incremental links stay byte-identical.
    pub incremental: bool,
    /// -Bsymbolic / -Bsymbolic-functions intra-library binding.
    pub bsymbolic: bald_args_elf::Bsymbolic,
    /// Symbols an --exclude-libs archive contributed as IR. The ordinary
    /// check matches the defining file's `archive.a(member.o)` name, which
    /// the plugin's regenerated objects no longer carry, so these names carry
    /// the exclusion across LTO.
    pub excluded_lto_symbols: &'a rustc_hash::FxHashSet<Vec<u8>>,
    /// --exclude-libs: archives whose symbols stay out of the dynamic
    /// export set ("ALL" matches every archive).
    pub exclude_libs: &'a [String],
    /// -init/-fini: symbol whose address DT_INIT/DT_FINI carries (when
    /// defined); the .init/.fini section address is the fallback.
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
    /// -z max-page-size: loadable-segment alignment (default PAGE).
    pub page_size: u64,
    /// -r: binning keeps sections verbatim (no SHF_MERGE dedup, no .eh_frame
    /// rebuild, no common allocation) so relocations stay meaningful.
    pub relocatable: bool,
    /// -Ttext-segment=<addr>: the load address of the first (text) segment for
    /// a non-PIE link, overriding the default 0x400000. Ignored for PIC output.
    pub image_base: Option<u64>,
    /// `-T`: the SECTIONS command of a linker script. Where it speaks it is
    /// authoritative — which output section an input section joins, in what
    /// order, at what address, and what symbols the script defines — and
    /// where it is silent bald's own rules still apply (orphan sections keep
    /// their usual output name and are placed among the script's sections by
    /// the ordinary ranking).
    pub script: Option<&'a bald_script_sections::Sections>,
    /// `FORCE_COMMON_ALLOCATION` in a script: allocate common symbols even
    /// in a relocatable link, where they would otherwise stay tentative.
    pub force_common: bool,
    /// Bare `--unique`: every orphan input section gets its own output
    /// section.
    pub unique_orphans: bool,
    /// riscv64 linker relaxation, and its gp-relative half (`--no-relax`,
    /// `--no-relax-gp`). Both on by default; neither means anything on a
    /// target that does not relax.
    pub relax: bool,
    pub relax_gp: bool,
    /// `--check-sections`: refuse an image whose allocated sections overlap.
    pub check_sections: bool,
    /// `--emit-relocs`: keep the input relocations in the output.
    pub emit_relocs: bool,
}
