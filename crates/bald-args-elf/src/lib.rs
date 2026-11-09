use bald_args_common::CommonArgs;
use bald_call_graph_types::NamedCallGraphEdge;
use std::path::{Path, PathBuf};
#[derive(Clone, PartialEq, Eq, Debug, Default)]
pub enum SectionOrder {
    #[default]
    Input,
    Reverse,
    /// Shuffled deterministically from this seed.
    Shuffle(u64),
    /// lld's `--shuffle-sections=GLOB=SEED`, in order: the input sections
    /// whose names match each glob shuffle among their own places, by its
    /// seed, or reverse there for a seed of -1 (`u64::MAX`).
    ShuffleMatching(std::sync::Arc<[(Box<str>, u64)]>),
    /// `--sort-section=name`: by input section name (a script's input
    /// descriptions sort as GNU ld rewrites them).
    SortByName,
    /// `--sort-section=alignment`: strictest alignment first.
    SortByAlignment,
}
/// `-N`/`-n`: a.out "magic" layouts with one compact segment for boot or standalone images.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Magic {
    /// Page-aligned segments, one per permission class. The default.
    #[default]
    Normal,
    /// `-n`/`--nmagic`: one segment, but data still starts on a page.
    NMagic,
    /// `-N`/`--omagic`: one segment, nothing page-aligned inside it.
    OMagic,
}
/// `--orphan-handling`: what to do about an output section a linker script
/// never named.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum OrphanHandling {
    /// Place it by the ordinary rules, silently. ld's default and bald's.
    #[default]
    Place,
    /// Place it, but say so — how a kernel build notices a section its
    /// script does not account for.
    Warn,
    /// Refuse the link.
    Error,
    /// `discard`: drop it, as `/DISCARD/` would.
    Discard,
}
/// What an undefined reference does to the link.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum UndefAction {
    /// The link fails and writes nothing, which is the default.
    #[default]
    Fail,
    /// `--warn-unresolved-symbols`: a warning, and the output is written
    /// with the reference left at zero.
    Warn,
    /// `--noinhibit-exec`: reported as the error it is, but the output is
    /// kept and the link succeeds — for the case where a partly-wrong
    /// executable is more use than none.
    ReportOnly,
}
/// The .note.gnu.build-id descriptor to emit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BuildId {
    /// A content hash of the output, this many bytes (sha1 => 20, md5
    /// => 16, fast => 8). bald's hash is non-cryptographic — a build-id need
    /// only be a stable, well-distributed identifier — so the style just
    /// sets the length; sha256's 32 bytes are a real SHA-256, as in mold.
    Hash(usize),
    /// An explicit descriptor supplied as `--build-id=0x<hex>`, emitted
    /// verbatim (for reproducible builds that pin the id).
    Hex(Vec<u8>),
    /// `--build-id=uuid`: 16 random bytes, drawn afresh for every link as in
    /// lld, emitted verbatim. Boxed so the enum keeps `Hex`'s size.
    Uuid(Box<[u8; 16]>),
}
/// Output debug-section compression, from `--compress-debug-sections`.
#[derive(Clone, Copy, PartialEq, Eq, Default, Debug)]
pub enum DebugCompress {
    /// Leave `.debug_*` sections uncompressed (the default, and the fallback
    /// for `=none` and unsupported algorithms).
    #[default]
    None,
    /// `SHF_COMPRESSED` with `ELFCOMPRESS_ZLIB` (`=zlib`, or the bare flag).
    Zlib,
    /// `SHF_COMPRESSED` with `ELFCOMPRESS_ZSTD` (`=zstd`).
    Zstd,
}
impl BuildId {
    /// Descriptor length in bytes.
    pub fn len(&self) -> usize {
        match self {
            BuildId::Hash(n) => *n,
            BuildId::Hex(b) => b.len(),
            BuildId::Uuid(b) => b.len(),
        }
    }
    /// The descriptor to write as is, unless it is a hash of the output.
    pub fn verbatim(&self) -> Option<&[u8]> {
        match self {
            BuildId::Hash(_) => None,
            BuildId::Hex(b) => Some(b),
            BuildId::Uuid(b) => Some(&b[..]),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}
/// --unresolved-symbols=<mode>: which undefined references are errors.
///
/// Measured against GNU ld on a reference from a regular object: ignore-all
/// and ignore-in-object-files link, report-all and ignore-in-shared-libs
/// fail, and report-all fails even for a shared library, where undefined
/// symbols are otherwise allowed.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Unresolved {
    #[default]
    Default,
    IgnoreAll,
    ReportAll,
    IgnoreInObjectFiles,
    IgnoreInSharedLibs,
}
impl Unresolved {
    /// Whether shared libraries' undefined references are left alone.
    pub fn ignores_shared_libs(self) -> bool {
        matches!(self, Self::IgnoreAll | Self::IgnoreInSharedLibs)
    }
    /// This mode after a later `--allow-shlib-undefined` (`allow`) or
    /// `--no-allow-shlib-undefined`: GNU ld keeps one setting for shared
    /// libraries' references, so the later option replaces that half.
    pub fn with_shlib_undefined(self, allow: bool) -> Self {
        match (self, allow) {
            (Self::ReportAll, true) => Self::IgnoreInSharedLibs,
            (Self::IgnoreInObjectFiles, true) => Self::IgnoreAll,
            (Self::IgnoreAll, false) => Self::IgnoreInObjectFiles,
            (Self::IgnoreInSharedLibs, false) => Self::ReportAll,
            (mode, _) => mode,
        }
    }
}
/// How a shared library binds references to its own exported symbols.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Bsymbolic {
    /// Default ELF semantics: exports are interposable (PLT/GOT-mediated).
    Off,
    /// -Bsymbolic-functions: function exports bind directly, data stays
    /// interposable.
    Functions,
    /// -Bsymbolic: everything binds directly within the library.
    All,
    /// --Bsymbolic-non-weak: everything except a WEAK definition, which
    /// stays interposable because being overridable is what weak means.
    NonWeak,
    /// --Bsymbolic-non-weak-functions: the same exemption, and data stays
    /// interposable as under -Bsymbolic-functions.
    NonWeakFunctions,
}
/// Loader symbol-hash tables requested by `--hash-style`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum HashStyle {
    Sysv,
    Gnu,
    #[default]
    Both,
}
/// Mutually exclusive ELF image shape selected by the command line.
///
/// `-static` is deliberately not part of this enum: it controls dependency
/// selection, while every one of these output kinds can be linked without
/// dynamic dependencies.
#[repr(u8)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum OutputKind {
    Executable,
    Pie,
    Shared,
    Relocatable,
}
impl OutputKind {
    /// Resolve the parser's compatibility flags while rejecting the one
    /// combination that has no coherent output semantics. `-shared` retains
    /// its historical precedence over `-pie` when both are supplied.
    pub const fn resolve(shared: bool, pie: bool, relocatable: bool) -> Option<Self> {
        if relocatable && (shared || pie) {
            None
        } else if relocatable {
            Some(Self::Relocatable)
        } else if shared {
            Some(Self::Shared)
        } else if pie {
            Some(Self::Pie)
        } else {
            Some(Self::Executable)
        }
    }
    #[inline]
    pub const fn is_pie(self) -> bool {
        matches!(self, Self::Pie)
    }
    #[inline]
    pub const fn is_shared(self) -> bool {
        matches!(self, Self::Shared)
    }
    #[inline]
    pub const fn is_relocatable(self) -> bool {
        matches!(self, Self::Relocatable)
    }
}
impl ElfArgs {
    /// Whether `--export-dynamic` takes effect. GNU ld ignores it where it
    /// makes no dynamic symbol table: a non-PIE executable without shared
    /// libraries, as every `-static` one is. There it neither roots
    /// `--gc-sections` nor keeps LTO definitions.
    pub fn exports_dynamic(&self, has_dsos: bool) -> bool {
        self.linking.export_dynamic
            && (has_dsos
                || !matches!(self.output_kind, OutputKind::Executable)
                || (!self.linking.ld_lld && self.layout.dynamic_linker.is_empty()))
    }
    /// Whether the shared libraries' own undefined references are checked
    /// (`--no-allow-shlib-undefined`, an executable's default; a shared
    /// library's only when asked for).
    pub fn checks_shlib_undefined(&self) -> bool {
        !self.linking.allow_shlib_undefined
            && !self.linking.unresolved.ignores_shared_libs()
            && (!self.output_kind.is_shared() || self.linking.report_shlib_undefined)
            && !self.output_kind.is_relocatable()
    }
}
/// Parsed ELF configuration, retained in concern-specific groups.
///
/// Keeping the validated output discriminant at the root makes the image
/// shape visible without granting every phase access to unrelated settings.
#[derive(Clone)]
pub struct ElfArgs {
    pub output_kind: OutputKind,
    pub layout: LayoutArgs,
    pub linking: LinkingArgs,
    pub dynamic: DynamicArgs,
    pub diagnostics: DiagnosticsArgs,
    pub script: ScriptArgs,
    pub optimization: OptimizationArgs,
}
/// Section and whole-image layout controls.
#[derive(Clone)]
pub struct LayoutArgs {
    /// Separate execute-only inputs; unsupported inputs are diagnosed after selection.
    pub xosegment: bool,
    /// Discard unreferenced sections.
    pub gc_sections: bool,
    /// PT_INTERP contents for dynamic executables.
    pub dynamic_linker: String,
    /// The command line named the interpreter, rather than leaving the
    /// default: a PIE then gets it without shared libraries too.
    pub dynamic_linker_given: bool,
    /// Executable stack: Some(true/false) forces it; None auto-detects from
    /// input .note.GNU-stack sections (default non-executable).
    pub execstack: Option<bool>,
    /// `-z nosectionheader`: write no section header table (and, since
    /// nothing could reach them without one, none of the tables it would
    /// have described).
    pub no_section_headers: bool,
    /// `--reverse-sections` / `--shuffle-sections[=SEED]`: disturb the order
    /// of input sections within their output section.
    pub section_order: SectionOrder,
    /// `--compress-sections=<glob>=<scheme>`: which non-allocated output
    /// sections to compress, and how. Later rules win over earlier ones.
    pub compress_rules: Vec<(String, DebugCompress)>,
    /// `--unique=PATTERN`: input sections matching the pattern each get an
    /// output section of their own instead of being merged by name.
    pub unique: Option<String>,
    /// `--symbol-ordering-file=FILE`: the sections defining these symbols go
    /// first in their output section, in this order — how a profile-driven
    /// build puts the hot code together.
    pub symbol_order: Vec<Vec<u8>>,
    pub symbol_order_file: bool,
    /// gold's `--section-ordering-file=FILE`: input section names (globs),
    /// whose sections follow the unlisted ones in their output section.
    pub section_ordering: Vec<Vec<u8>>,
    pub section_ordering_script: Option<Box<bald_script_sections::Sections>>,
    /// `--warn-symbol-ordering`: say when a name in that file went unused.
    pub warn_symbol_ordering: bool,
    /// `--print-icf-sections`: report each section folded into another.
    pub print_icf_sections: bool,
    /// `--keep-unique=SYM`: the section defining SYM is not folded.
    pub keep_unique: Vec<String>,
    /// `--ignore-data-address-equality`: `--icf=all` may fold read-only
    /// data whose address is significant.
    pub ignore_data_address_equality: bool,
    pub ignore_function_address_equality: bool,
    /// `--spare-program-headers=N`: leave N unused entries in the program
    /// header table for a post-link tool. Unset: four if `--incremental`.
    pub spare_program_headers: Option<u64>,
    /// `--rosegment` (default) / `--no-rosegment`: whether read-only data
    /// gets a LOAD segment of its own or shares the executable one.
    pub rosegment: bool,
    /// `-N`/`-n`: one compact LOAD segment instead of page-separated ones.
    pub magic: Magic,
    /// `--package-metadata=JSON`: emit a `.note.package` note carrying the
    /// distribution's description of what built this binary.
    pub package_metadata: Option<String>,
    /// Emit a .note.gnu.build-id note. `None` disables it; the style selects
    /// the descriptor (a content hash of N bytes, or an explicit value).
    pub build_id: Option<BuildId>,
    /// Place RELRO sections in a PT_GNU_RELRO segment, enabled by default.
    pub relro: bool,
    /// Build `.eh_frame_hdr` and its PT_GNU_EH_FRAME program header.
    /// `--no-eh-frame-hdr` suppresses both.
    pub eh_frame_hdr: bool,
    pub no_ld_generated_unwind_info: bool,
    /// Resolve all relocations at load time (BIND_NOW); makes .got.plt RELRO
    /// too (full RELRO).
    pub now: bool,
    /// Pack R_*_RELATIVE dynamic relocations into the compact RELR bitmap
    /// (.relr.dyn / DT_RELR). -z pack-relative-relocs / --pack-dyn-relocs=relr.
    pub pack_relative_relocs: bool,
    pub pack_relative_relocs_glibc: bool,
    pub android_packed_relocs: bool,
    /// `-z mark-plt` (x86-64).
    pub mark_plt: bool,
    /// Dynamic symbol hash tables to emit (`--hash-style=sysv|gnu|both`).
    pub hash_style: HashStyle,
    /// Compress output `.debug_*` sections into the ELF `SHF_COMPRESSED`
    /// format. --compress-debug-sections=zlib|zstd.
    pub compress_debug: DebugCompress,
    /// --section-start=NAME=ADDR, and the -Ttext/-Tdata/-Tbss spellings: an
    /// explicit virtual address for one output section. GNU ld gives such a
    /// section a LOAD segment of its own so the file offset stays compact
    /// while the address jumps, and Bald does the same.
    pub section_start: Vec<(String, u64)>,
    /// `--section-order`, `--section-align`, `--physical-image-base`,
    /// `--filler`, `-z [no]keep-text-section-prefix`, `-z separate-*`,
    /// `-Trodata-segment`, `-Tldata-segment`.
    pub control: bald_layout_control::LayoutControl,
    /// -z max-page-size=N: loadable-segment alignment.
    pub max_page_size: Option<u64>,
    /// Mold's controls over which input sections reach the output, in what
    /// form, and what the dynamic-relocation places hold.
    pub content: ContentOptions,
}
/// Output-content requests mold adds to the usual ld set.
#[derive(Clone, Debug, Default)]
pub struct ContentOptions {
    /// `--zero-to-bss`: a writable data section with no relocations and
    /// nothing but zero bytes becomes NOBITS, costing file size nothing.
    pub zero_to_bss: bool,
    /// `--[no-]apply-dynamic-relocs`: whether a place a RELA dynamic
    /// relocation fills also carries its link-time value. `None` is the
    /// target's default, which only riscv64 answers with no.
    pub apply_dynamic_relocs: Option<bool>,
    /// `--relocatable-merge-sections`: under `-r`, collect input sections
    /// into output sections by the final link's name rules
    /// (`.text.foo` -> `.text`) instead of keeping each name.
    pub relocatable_merge_sections: bool,
    /// `--discard-section=NAME`, less any `--no-discard-section=NAME` given
    /// later: input sections of exactly these names are left out.
    pub discard_sections: Vec<String>,
}
/// Input selection and symbol-resolution controls.
#[derive(Clone)]
pub struct LinkingArgs {
    pub standard_library_dirs: bool,
    pub no_standard_libraries: bool,
    /// Leading -static forbids shared objects; search state stays positional.
    pub static_mode: bool,
    /// Positional library-search mode after the final argument, for late inputs.
    pub late_static: bool,
    /// Final positional --as-needed state for implicit dependent libraries.
    pub late_as_needed: bool,
    /// Undefined references: fail (default), warn, or keep output.
    pub undef_action: UndefAction,
    /// Explicit `--noinhibit-exec`, independent of diagnostic severity.
    pub noinhibit_exec: bool,
    /// `--verbose`: report the version and every file the link opens.
    pub verbose: bool,
    /// `--gc-keep-exported`: retain executable exports under `--gc-sections`.
    pub gc_keep_exported: bool,
    /// `--ignore-unresolved-symbol=SYM`: this name being undefined is not an
    /// error and not a warning.
    pub ignore_unresolved: Vec<String>,
    /// `--cmse-implib`: `--out-implib` writes an ARMv8-M Secure Gateway
    /// import library (see `bald_arm_cmse`).
    pub cmse_implib: bool,
    /// `--in-implib=FILE`: the Secure Gateway import library whose veneer
    /// addresses this link keeps.
    pub in_implib: Option<PathBuf>,
    /// `--out-implib=FILE` under `--cmse-implib`.
    pub out_implib: Option<PathBuf>,
    /// `--orphan-handling`: what a section the script never named does.
    pub orphan_handling: OrphanHandling,
    /// `--print-gc-sections`: report each section `--gc-sections` removed.
    pub print_gc_sections: bool,
    pub print_gc_sections_file: Option<std::path::PathBuf>,
    pub target_options: Vec<&'static str>,
    /// The `-z` requests that carry a value: loader flag bits and the stack
    /// size.
    pub z_flags: ZFlags,
    /// `--just-symbols=FILE` (also `-R FILE`): take the symbols of another
    /// program as absolute addresses, without linking any of its content.
    pub just_symbols: Vec<String>,
    pub just_symbol_positions: Vec<usize>,
    /// `--allow-shlib-undefined`: do not check that the shared libraries on
    /// the line can bind their own references. ld's default is to check for
    /// an executable and to skip it for a shared library, and so is this.
    pub allow_shlib_undefined: bool,
    /// `--no-allow-shlib-undefined` (or an `--unresolved-symbols` mode that
    /// reports shared libraries' references) was given last: a shared
    /// output checks them too, as in GNU ld.
    pub report_shlib_undefined: bool,
    /// Run as ld.lld: where GNU ld and lld differ, follow lld.
    pub ld_lld: bool,
    /// The first misuse of `--start-group`/`--start-lib` brackets ld.lld
    /// refuses (GNU-style drivers ignore it).
    pub lld_bracket_error: Option<&'static str>,
    /// An option only ld.lld takes was given (`lld_only_option`).
    pub lld_options: bool,
    /// `--retain-symbols-file=FILE`: the only names `.symtab` keeps. The
    /// file is read at parse time so a missing one fails the command line,
    /// not the link.
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    /// GNU `--sysroot`: expands `-L=...`, `-L$SYSROOT/...`, and linker-script
    /// SEARCH_DIR entries using those spellings.
    pub sysroot: Option<PathBuf>,
    /// Export every defined global symbol into the dynamic symbol table of an
    /// executable (-E / --export-dynamic), so a dlopen'd module or a DSO can
    /// bind back to the main program. Always true for a shared library.
    pub export_dynamic: bool,
    /// -z defs / --no-undefined: forbid undefined symbols in -shared links.
    pub no_undefined: bool,
    /// --spare-dynamic-tags=N: extra DT_NULL slots at the end of .dynamic,
    /// which post-link tools use to add tags without moving the section.
    pub spare_dynamic_tags: u64,
    /// --unresolved-symbols=<mode>.
    pub unresolved: Unresolved,
    /// -fini: symbol whose address DT_FINI carries.
    pub fini: Option<String>,
    /// --incremental: lay out .text-class sections with growth slack so
    /// future size-drifting edits can be patched in place. Deterministic;
    /// costs output size.
    pub incremental: bool,
    /// `FORCE_COMMON_ALLOCATION`: allocate common symbols even under `-r`.
    pub force_common: bool,
    /// GNU `-Ur`: bind encapsulation symbols inside the partial object.
    pub relocatable_constructors: bool,
    /// `--fortran-common` (true) or `--no-fortran-common`: whether an
    /// archive member's real definition upgrades a common symbol. Unset,
    /// GNU ld's drivers do and ld.lld, as lld 23, does not.
    pub fortran_common: Option<bool>,
    /// `--sort-common[=ascending|descending]`: order common symbols by
    /// alignment when allocating them, packing away the padding.
    pub sort_common: SortCommon,
    /// `--dependent-libraries` (the default): add the libraries an object
    /// asks for in its `.deplibs` section, the way lld does.
    pub dependent_libraries: bool,
    /// `--no-gnu-unique`: write STB_GNU_UNIQUE symbols as ordinary globals,
    /// for a loader (or a `dlclose`-heavy program) that does not want the
    /// once-only semantics.
    pub gnu_unique: bool,
    /// `--no-define-common` / `INHIBIT_COMMON_ALLOCATION`: do not give common
    /// symbols addresses, leaving them to the loader. Shared libraries only,
    /// as in ld.
    pub no_define_common: bool,
    /// `NOCROSSREFS` groups from a script: (to_only, output section names).
    pub no_cross_refs: Vec<(bool, Vec<Vec<u8>>)>,
    pub no_cross_refs_from: Option<usize>,
    /// -plugin <path>: the LTO plugin shared object (GCC's liblto_plugin.so
    /// or LLVM's LLVMgold.so).
    pub plugins: Vec<(String, Vec<String>)>,
    pub plugin: Option<String>,
    /// Plugin options in command-line order, including `-mllvm` and `--lto-O` aliases.
    pub plugin_opts: Vec<String>,
    pub fat_lto_objects: bool,
}
/// Dynamic symbol and loader metadata controls.
#[derive(Clone)]
pub struct DynamicArgs {
    /// Link-time-only search paths for indirect shared-library dependencies.
    pub rpath_link: Vec<String>,
    /// Emit DT_RPATH instead of DT_RUNPATH.
    pub legacy_rpath: bool,
    /// `LD_RUN_PATH` as GNU ld read it at entry: the output's run path when
    /// no `-rpath` is given (never set for ld.lld, which ignores it).
    pub run_path: Option<String>,
    /// `--audit`/`--depaudit`: audit libraries for this object (DT_AUDIT)
    /// and for its dependencies (DT_DEPAUDIT).
    pub audit: Vec<String>,
    pub depaudit: Vec<String>,
    /// `--filter`/`--auxiliary`: objects the loader consults for a symbol
    /// instead of (DT_FILTER) or before (DT_AUXILIARY) this one.
    pub filter: Vec<String>,
    pub auxiliary: Vec<String>,
    /// Parsed --version-script: controls which defined globals are exported and
    /// assigns them symbol versions.
    pub version_script: Option<bald_version_script::VersionScript>,
    pub version_exports_section: Option<String>,
    /// Symbols named by --dynamic-list / --export-dynamic-symbol and their
    /// variants: an executable adds them to .dynsym, and a shared library
    /// keeps them interposable even under symbolic binding.
    pub dynamic_list: Option<bald_version_script::DynamicList>,
    /// Data symbols count as listed: --dynamic-list-data asks for it, and
    /// -Bsymbolic-functions *is* symbolic binding with that same rule — but
    /// only while no explicit list option is present, which replaces it.
    pub dynamic_data: bool,
    /// A --dynamic-list* option was given, as opposed to only an
    /// --export-dynamic-symbol* one. In a shared library that means symbolic
    /// binding with the list as its exception set: every unlisted export
    /// binds directly, exactly as -Bsymbolic would.
    pub dynamic_list_symbolic: bool,
    /// --no-undefined-version: exact names in the version script that match
    /// no defined symbol are errors (GNU semantics; rustc passes this).
    pub no_undefined_version: bool,
    /// Content hash of aux inputs read at parse time (version scripts):
    /// folded into the null-link args hash so content edits re-link.
    pub aux_hash: u64,
    /// --wrap symbols: an undefined reference to `sym` resolves to
    /// `__wrap_sym`, and `__real_sym` resolves to `sym`.
    pub wrap: Vec<String>,
    /// --defsym name=value: inject an absolute defined symbol.
    pub defsyms: Vec<(String, u64)>,
    /// --defsym name=other: define `name` as an alias of symbol `other`.
    pub defsym_aliases: Vec<(String, String)>,
    /// GNU assignment: name, input boundary, PROVIDE flag and enclosing group.
    pub extraction_definitions: Vec<(Vec<u8>, usize, bool, u32)>,
    /// -Bsymbolic / -Bsymbolic-functions intra-library binding.
    pub bsymbolic: Bsymbolic,
    /// -u/--undefined/--require-defined: enter these as strong undefined
    /// references (forcing archive extraction and rooting collection).
    pub undefined: Vec<bald_script_name::Name>,
    /// Original LLD script reads, with an optional PROVIDE condition.
    pub wrap_script_reads: Vec<(bald_script_name::Name, Option<bald_script_name::Name>)>,
    /// --require-defined: the subset of `undefined` that must end up defined.
    /// A plain `-u` left unsatisfied is not an error, as in ld and mold.
    pub require_defined: Vec<String>,
    /// --exclude-libs: archives whose symbols are not exported from a shared
    /// library's dynsym ("ALL" covers every archive).
    pub exclude_libs: Vec<String>,
    /// `--undefined-glob=<pattern>`: `-u` over a glob, extracting every
    /// archive member that defines a matching symbol.
    pub undefined_glob: Vec<String>,
}
/// Optional reports, diagnostics, and side outputs.
#[derive(Clone)]
pub struct DiagnosticsArgs {
    /// Executable stack and RWX-segment diagnostics. Warning is the default,
    /// as in ld; the error forms fail the link.
    pub warn_execstack: bool,
    pub warn_execstack_explicit: bool,
    pub error_execstack: bool,
    /// `--warn-textrel`: None selects the target's default for DT_TEXTREL.
    pub warn_textrel: Option<bool>,
    /// `--warn-common`: report merged or overridden common symbols.
    pub warn_common: bool,
    pub warn_rwx_segments: bool,
    pub warn_rwx_explicit: bool,
    pub error_rwx_segments: bool,
    /// `--print-archive-stats=FILE`: how many members each archive holds and
    /// how many the link extracted.
    pub print_archive_stats: Option<PathBuf>,
    /// `--why-extract=FILE`: for each extracted archive member, the
    /// reference and the symbol that pulled it in.
    pub why_extract: Option<PathBuf>,
    /// `--print-symbol-counts=FILE`: gold's per-file symbol accounting.
    pub print_symbol_counts: Option<PathBuf>,
    /// `--gdb-index`: build the `.gdb_index` section gdb reads instead of
    /// scanning every compilation unit at startup.
    pub gdb_index: bool,
    pub debug_names: bool,
    /// `--separate-debug-file[=FILE]`: move the debug sections into a file
    /// of their own and leave a `.gnu_debuglink` behind. `None` when off;
    /// the path defaults to `<output>.dbg`.
    pub separate_debug_file: Option<PathBuf>,
    /// -M/--print-map: write the link map to stdout.
    pub print_map: bool,
    /// `--why-live=<glob>`: for each matching symbol that survived
    /// `--gc-sections`, the chain of references that kept it.
    pub why_live: Vec<String>,
    /// `--error-limit=N`: how many of a list of errors to print (0: all).
    pub error_limit: usize,
    /// `--save-temps`: keep the LTO plugin's intermediate objects.
    pub save_temps: bool,
    /// `--print-symbol-order=FILE`: write the order the call graph produced,
    /// in the form `--symbol-ordering-file` reads back.
    pub print_symbol_order: Option<PathBuf>,
    /// `-y`/`--trace-symbol`: report every file that defines or references
    /// these names.
    pub trace_symbols: Vec<String>,
    /// `--cref`: print the cross-reference table.
    pub cref: bool,
    /// `--print-dependencies` (mold): print which input section needs which
    /// file for which symbol.
    pub print_dependencies: bool,
}
/// Validated linker-script state retained for layout.
#[derive(Clone)]
pub struct ScriptArgs {
    pub script_position: Option<usize>,
    pub script_group: u32,
    /// Whether an explicit or positional script already declared STARTUP.
    pub startup_declared: bool,
    pub cli_script_order: Option<Box<bald_input_script::CliScriptOrder>>,
    /// `-T`/`--script`: the SECTIONS command of a linker script — which
    /// output section each input section joins, in what order, at what
    /// address (see `bald_script`), or, with INSERT, a block added to the
    /// linker's own layout. The rest of the script is applied while parsing
    /// the arguments: INPUT/GROUP entries join the input list, ENTRY()
    /// supplies the entry symbol when `-e` did not, SEARCH_DIR() the
    /// library path.
    pub script_sections: Option<std::sync::Arc<bald_script_sections::Sections>>,
    /// FORMAT constraints and the final recognized GNU ARCH declaration.
    pub script_targets: Vec<String>,
    pub format_events: Vec<bald_script_types::OutputFormatEvent>,
    pub input_format_events: Vec<(usize, bool)>,
    pub script_output_arch: Option<String>,
    /// `--force-group-allocation` or `FORCE_GROUP_ALLOCATION`: a relocatable
    /// output's group members become ordinary sections.
    pub force_group_allocation: bool,
    /// GNU literal file producers observe the final command-line input mode.
    pub literal_input_mode: Option<bald_args_common::NamedFilePosition>,
    /// `script_sections` is no `-T` script, only the `--defsym name=expr`
    /// assignments: an ELF link evaluates them, other formats ignore them
    /// like any `--defsym`.
    pub defsyms_only: bool,
    /// The `-T` scripts' `SEARCH_DIR`s (on the library path too), which GNU
    /// ld also searches for the DT_NEEDED entries of shared libraries.
    pub search_dirs: Vec<PathBuf>,
    /// A `-T` (or `-dT`) script took the default script's place, so its
    /// `SEARCH_DIR`s are not searched for DT_NEEDED entries.
    pub replaces_default_script: bool,
}
/// Optional transformations and target-specific optimizations.
#[derive(Clone)]
pub struct OptimizationArgs {
    pub merge_sections: bool,
    /// `--use-android-relr-tags`: spell the RELR tags the way Android's
    /// loader learned them, before the generic ABI adopted the feature.
    pub android_relr_tags: bool,
    /// Memory tagging: Android's `.note.android.memtag` and AArch64's
    /// DT_AARCH64_MEMTAG_* tags.
    pub memtag: bald_args_elf_formats::Memtag,
    /// `--execute-only`: the text segment is executable and not readable.
    pub execute_only: bool,
    pub balanced_order: bald_balanced_order_types::BalancedOrder,
    /// `--call-graph-profile-sort`: order text sections by the call graph
    /// the objects carry in `.llvm.call-graph-profile`. On by default, as in
    /// lld.
    pub call_graph_profile_sort: bald_call_graph_types::CallGraphProfileSort,
    /// `--call-graph-ordering-file=FILE`: the same graph, given as
    /// `<caller> <callee> <count>` lines instead of measured sections.
    pub call_graph_order: Vec<NamedCallGraphEdge>,
    /// An explicit file replaces object profiles even when it contains no edges.
    pub call_graph_order_file: bool,
    /// Ordered byte-preserving input path rewrites, applied before opening.
    pub remap_inputs: Vec<(Vec<u8>, PathBuf, usize)>,
    /// Bare `--unique` gives each orphan input section its own output section.
    pub unique_orphans: bool,
    /// riscv64 linker relaxation (`--no-relax` turns it off), and its
    /// gp-relative half on its own (`--no-relax-gp`). Both on by default, as
    /// in GNU ld. ld splits the gp form out because an access rewritten to
    /// read from `gp` is only correct if the program really does load that
    /// register. Neither means anything on a target that does not relax.
    pub relax: bool,
    pub relax_gp: bool,
    pub branch_to_branch: bool,
    pub optimize_bb_jumps: bool,
    /// `--fix-cortex-a53-843419` and `--fix-cortex-a53-835769`: move the
    /// instructions those AArch64 errata need out of line.
    pub fix_cortex_a53_843419: bool,
    /// Its `full` (the default) and `adr` forms try an ADR first.
    pub fix_cortex_a53_843419_adr: bool,
    pub arm: ArmOptions,
    pub fix_cortex_a53_835769: bool,
    pub big_endian: Option<bool>,
    /// `--be8` / `--be32`: a big-endian ARM image with little-endian code
    /// (BE8, what ARMv6 and later run) or big-endian code (BE32).
    pub arm_be8: Option<bool>,
    pub power10_stubs: Option<bool>,
    pub emulation: Option<bald_elf_types::Arch>,
    /// The executable name supplies a default, which OUTPUT_FORMAT can replace.
    pub emulation_default: bool,
    pub osabi: Option<u8>,
    /// Raw output format, including script `OUTPUT_FORMAT`.
    pub oformat: Option<bald_args_elf_formats::RawFormat>,
    /// `--print-memory-usage`: report how much of each MEMORY region the
    /// link spent.
    pub print_memory_usage: bool,
    /// `--emit-relocs`/`-q`: emit rewritten relocation tables.
    pub emit_relocs: bool,
    /// Reject overlapping allocated sections (default, as in GNU ld).
    pub check_sections: bool,
}
/// An input path rewrite: the new path, or `None` to keep it.
pub type InputRemap = Box<dyn Fn(&Path, usize) -> Option<PathBuf> + Send + Sync>;
impl OptimizationArgs {
    pub fn input_remap(&self) -> Option<InputRemap> {
        Self::remap_rules(&self.remap_inputs)
    }
    pub fn remap_rules(remap_inputs: &[(Vec<u8>, PathBuf, usize)]) -> Option<InputRemap> {
        if remap_inputs.is_empty() {
            return None;
        }
        let rules: Vec<_> = remap_inputs
            .iter()
            .filter(|(from, _, _)| from.iter().any(|b| matches!(b, b'?' | b'*' | b'[')))
            .map(|(from, to, before)| {
                let pattern =
                    std::str::from_utf8(from).map(bald_symbol_pattern::Pattern::parse).map_err(|_| from.clone());
                (pattern, to.clone(), *before)
            })
            .collect();
        let mut exact = std::collections::HashMap::<Vec<u8>, Vec<(PathBuf, usize)>>::new();
        for (name, to, before) in remap_inputs {
            if !name.iter().any(|b| matches!(b, b'?' | b'*' | b'[')) {
                exact.entry(name.clone()).or_default().push((to.clone(), *before));
            }
        }
        Some(Box::new(move |path: &Path, position: usize| {
            let name = path.as_os_str().as_encoded_bytes();
            if let Some((to, _)) =
                exact.get(name).and_then(|rules| rules.iter().rev().find(|(_, before)| *before <= position))
            {
                return Some(to.clone());
            }
            rules
                .iter()
                .find(|(pattern, _, before)| {
                    *before <= position
                        && pattern.as_ref().map_or_else(
                            |raw| bald_symbol_pattern::matches_wildcard_bytes(raw, name),
                            |pattern| pattern.matches(name),
                        )
                })
                .map(|(_, to, _)| to.clone())
        }))
    }
}
pub struct LinkArgs<'view, 'arg> {
    pub common: &'view CommonArgs<'arg>,
    pub elf: &'view ElfArgs,
}
/// `--sort-common`: the alignment order common symbols are allocated in.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum SortCommon {
    /// Input order.
    #[default]
    None,
    Ascending,
    /// ld's default for a bare `--sort-common`.
    Descending,
}
/// `-z cet-report=`: how an input object missing a CET property is reported.
#[derive(Clone, Copy, Default, PartialEq, Eq, Debug)]
pub enum CetReport {
    #[default]
    None,
    Warning,
    Error,
}

/// 32-bit ARM's link options: how its platform-defined relocations read
/// and which instruction rewrites the link makes.
#[derive(Clone, Copy, Debug, Default)]
pub struct ArmOptions {
    /// `--target1-rel`: R_ARM_TARGET1 is R_ARM_REL32 (else ABS32).
    pub target1_rel: bool,
    /// `--target2=`: what R_ARM_TARGET2 is. None takes the emulation's:
    /// REL32 for bare-metal `armelf`, GOT_PREL for Linux.
    pub target2: Option<ArmTarget2>,
    /// `-m armelf`/`armelfb`: the bare-metal EABI emulation.
    pub bare_metal: bool,
    /// `--fix-v4bx` / `--fix-v4bx-interworking`: rewrite each `bx rn` the
    /// assembler marked with R_ARM_V4BX for an ARMv4 core.
    pub fix_v4bx: FixV4bx,
    /// `--long-plt`: four-instruction PLT entries that reach any `.got.plt`.
    pub long_plt: bool,
    /// `--pic-veneer`: use relative ARM thunk targets even in a fixed image.
    pub pic_veneer: bool,
    /// `--[no-]merge-exidx-entries`: fold an unwind-index entry into the one
    /// before when they say the same (ld's default).
    pub merge_exidx: bool,
    /// `--[no-]fix-arm1176`: no BLX immediate for ARMv5T to ARMv6K code
    /// (ld's default), whose ARM1176 cores mispredict it.
    pub fix_arm1176: bool,
    /// `--[no-]fix-cortex-a8`; None is ld's default, on for ARMv7-A.
    pub fix_cortex_a8: Option<bool>,
    /// `--vfp11-denorm-fix=`.
    pub vfp11: bald_aarch64_errata_types::Vfp11Fix,
    /// `--fix-stm32l4xx-629360[=]`.
    pub stm32l4xx: bald_aarch64_errata_types::Stm32l4xxFix,
}

impl ArmOptions {
    /// The relocation type `rtype` reads as: TARGET1 and TARGET2 become the
    /// one the options and emulation name, and the old-style PC24 branch a
    /// JUMP24, as lld reads it; every other type is itself.
    pub fn effective(&self, rtype: u32) -> u32 {
        const R_ARM_PC24: u32 = 1;
        const R_ARM_JUMP24: u32 = 29;
        const R_ARM_ABS32: u32 = 2;
        const R_ARM_REL32: u32 = 3;
        const R_ARM_TARGET1: u32 = 38;
        const R_ARM_TARGET2: u32 = 41;
        const R_ARM_GOT_PREL: u32 = 96;
        match rtype {
            R_ARM_TARGET1 if self.target1_rel => R_ARM_REL32,
            R_ARM_TARGET1 => R_ARM_ABS32,
            R_ARM_TARGET2 => {
                match self.target2.unwrap_or(if self.bare_metal { ArmTarget2::Rel } else { ArmTarget2::GotRel }) {
                    ArmTarget2::Rel => R_ARM_REL32,
                    ArmTarget2::Abs => R_ARM_ABS32,
                    ArmTarget2::GotRel => R_ARM_GOT_PREL,
                }
            }
            R_ARM_PC24 => R_ARM_JUMP24,
            other => other,
        }
    }
}

/// `--target2=rel|abs|got-rel`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArmTarget2 {
    Rel,
    Abs,
    GotRel,
}

/// `--fix-v4bx`: `mov pc, rn` for a `bx rn`; `--fix-v4bx-interworking`: a
/// branch to a veneer that interworks when the target is Thumb.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum FixV4bx {
    #[default]
    None,
    Rewrite,
    Interworking,
}

/// `-z call-nop=`: the byte that pads `call *foo@GOTPCREL(%rip)` rewritten
/// into a direct `call foo`, before (prefix) or after (suffix) it. GNU ld's
/// default is the `addr32` prefix, 0x67.
#[derive(Clone, Copy, Debug)]
pub struct CallNop {
    pub suffix: bool,
    pub byte: u8,
}

impl Default for CallNop {
    fn default() -> Self {
        Self { suffix: false, byte: 0x67 }
    }
}

/// x86 control-flow enforcement and ISA-level requests, and AArch64 branch
/// protection.
#[derive(Clone, Copy, Default, Debug)]
pub struct CetOptions {
    pub zicfiss: Option<bool>,
    pub zicfiss_report: CetReport,
    pub zicfilp_unlabeled_report: CetReport,
    /// `-z force-bti`: force BTI compatibility, reporting unmarked inputs.
    pub force_bti: bool,
    /// `-z pac-plt`: authenticate PLT targets; legacy outputs carry the PAC bit.
    pub pac_plt: bool,
    pub bti_report: Option<CetReport>,
    /// Report unmarked objects when any input carries AArch64 PAuth core info.
    pub pauth_report: CetReport,
    /// `-z gcs=always` (`Some(true)`) or `never` (`Some(false)`); `implicit`
    /// keeps what every input agrees on.
    pub gcs: Option<bool>,
    /// `-z gcs-report=`; `None` when not given.
    pub gcs_report: Option<CetReport>,
    /// `-z gcs-report-dynamic=`: shared libraries lacking the GCS bit;
    /// `None` when not given.
    pub gcs_report_dynamic: Option<CetReport>,
    /// `-z ibt`: mark the output IBT-compatible whatever the inputs say.
    pub ibt: bool,
    /// `-z force-ibt`: `-z ibt`, warning about inputs that lack IBT unless
    /// `-z cet-report` reports them, as lld does.
    pub force_ibt: bool,
    /// `-z shstk`: mark the output shadow-stack compatible.
    pub shstk: bool,
    /// `-z ibtplt` (implied by `-z ibt`): landing pads in the PLT even when
    /// the inputs do not all carry IBT.
    pub ibt_plt: bool,
    /// lld's `-z retpolineplt`: x86 PLT entries branch through a retpoline.
    pub retpoline_plt: bool,
    pub report: CetReport,
    /// `-z x86-64-v2/v3/v4`: GNU_PROPERTY_X86_ISA_1_NEEDED bits to add.
    pub isa_level: u32,
    /// `-z rewrite-endbr`: turn landing pads nothing can reach indirectly
    /// into NOPs.
    pub rewrite_endbr: bool,
    /// `-z lam-u48` (which implies U57) and `-z lam-u57`: mark the output
    /// LAM-compatible whatever the inputs say.
    pub lam_u48: bool,
    pub lam_u57: bool,
    /// `-z lam-u48-report=` and `-z lam-u57-report=` (`-z lam-report=` sets
    /// both): inputs lacking the bit.
    pub lam_u48_report: CetReport,
    pub lam_u57_report: CetReport,
    /// `-z indirect-extern-access` (`Some(true)`) or `-z
    /// noindirect-extern-access` (`Some(false)`): set or clear
    /// GNU_PROPERTY_1_NEEDED_INDIRECT_EXTERN_ACCESS.
    pub indirect_extern_access: Option<bool>,
    /// `-z isa-level-report=`: name each input's needed (1) and used (2)
    /// x86-64 ISA levels.
    pub isa_level_report: u8,
}

/// How the link settles the symbols no input defines: unresolved weak
/// references and the `__start_`/`__stop_` section markers. Small and
/// `Copy`, so resolution can carry it without borrowing the arguments.
#[derive(Clone, Copy, Default)]
pub struct SymbolPolicy {
    /// `-z dynamic-undefined-weak` / `-z nodynamic-undefined-weak`: whether
    /// a weak reference nothing defines is left for the loader to bind
    /// (in .dynsym) or settled to zero at link time. None is bald's default:
    /// dynamic whenever a loader is present, as GNU ld does.
    pub dynamic_undefined_weak: Option<bool>,
    /// `-z start-stop-visibility=V`: the visibility of `__start_`/`__stop_`
    /// symbols, as an `st_other` value. None is ld's default, protected.
    pub start_stop_visibility: Option<u8>,
    /// mold's `--start-stop`: every output section gets `__start_`/`__stop_`
    /// symbols, a name that is not a C identifier spelled without its leading
    /// dot and with every other non-alphanumeric byte as `_`.
    pub start_stop_all: bool,
    /// `-z start-stop-gc`: a `__start_`/`__stop_` reference does not keep
    /// the sections it brackets alive under `--gc-sections`.
    pub start_stop_gc: bool,
    /// Run as ld.lld: a script assignment's symbol is typed and placed as
    /// ld.lld does it, not as GNU ld does.
    pub ld_lld: bool,
    /// gold's `--weak-unresolved-symbols`: a reference nothing defines is
    /// weak, so it is not an error and binds to 0 (or the loader's answer).
    pub weak_unresolved: bool,
}

/// Additional `-z` requests.
#[derive(Clone, Default)]
pub struct ZFlags {
    /// GNU_PROPERTY_MEMORY_SEAL, with last-option-wins overrides.
    pub memory_seal: Option<bool>,
    pub no_combreloc: bool,
    pub common_page_size: Option<u64>,
    /// Reject links that require a COPY relocation.
    pub no_copy_reloc: bool,
    /// The x86-only implicit COPY prohibition from indirect-extern-access.
    pub indirect_extern_no_copy: bool,
    /// DT_FLAGS_1 bits asked for by name (`-z nodelete`, `-z interpose`, ...).
    pub dt_flags_1: u64,
    /// DT_GNU_FLAGS_1 bits (`-z unique`: DF_GNU_1_UNIQUE).
    pub gnu_flags_1: u64,
    /// DT_FLAGS bits that come with them (`-z origin` sets DF_ORIGIN too).
    pub dt_flags: u64,
    /// `-z stack-size=N`: PT_GNU_STACK's p_memsz, the stack the loader
    /// should give this program; `-z nognustack` (lld) writes no such header.
    pub stack_size: Option<u64>,
    pub nognustack: bool,
    /// lld's `-z dead-reloc-in-nonalloc=GLOB=VALUE`, in order: what a
    /// matching non-allocated section's reference to a discarded section
    /// holds instead of 0 (1 in `.debug_ranges` and `.debug_loc`).
    pub dead_reloc: Vec<(String, u64)>,
    /// `-z notext` (`Some(true)`): a dynamic relocation against a read-only
    /// section marks the output DT_TEXTREL. `-z text` (`Some(false)`) makes
    /// such a relocation fail the link, which is the default (as in ld.lld)
    /// except on SH-4, whose own `Scrt1.o` needs text relocations.
    pub notext: Option<bool>,
    /// `-z rodynamic`: `.dynamic` is read-only, so it carries no DT_DEBUG
    /// slot for a debugger to fill in.
    pub rodynamic: bool,
    pub cet: CetOptions,
    /// Weak-undefined and `__start_`/`__stop_` policy.
    pub symbols: SymbolPolicy,
    /// `-z execstack-if-needed`: an input's executable `.note.GNU-stack`
    /// makes the stack executable, without the warning it otherwise earns.
    pub execstack_if_needed: bool,
    /// `-z common`: a relocatable link's common symbols are STT_COMMON.
    pub common_type: Option<bool>,
    /// `-z unique-symbol`: a relocatable link numbers every local's name.
    pub unique_locals: bool,
    pub call_nop: CallNop,
    /// `-z report-relative-reloc`: list each R_*_RELATIVE record (x86).
    pub report_relative: bool,
    /// `-z noreloc-overflow`: unresolved PIC R_X86_64_32 becomes RELATIVE.
    pub no_reloc_overflow: bool,
    /// lld's `-z rela` (true) or `-z rel` (false): the dynamic relocation
    /// format asked for, accepted where it is the target's own.
    pub dynamic_rela: Option<bool>,
    /// GNU ld's `--no-warn-mismatch`: link inputs whose ABI flags disagree.
    pub no_warn_mismatch: bool,
}

impl DynamicArgs {
    /// Export-only lists do not replace LLD's function-only data exemption.
    pub fn lld_binding_defaults(&mut self) {
        if !self.dynamic_list_symbolic && matches!(self.bsymbolic, Bsymbolic::Functions | Bsymbolic::NonWeakFunctions) {
            self.dynamic_data = true;
        }
    }
}
