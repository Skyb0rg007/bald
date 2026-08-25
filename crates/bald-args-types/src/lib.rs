use std::path::PathBuf;

/// `--reverse-sections` / `--shuffle-sections[=SEED]`: how to disturb the
/// order of input sections inside their output section. A debugging aid —
/// code that depends on an order nothing promised shows up as a program that
/// behaves differently when the order changes.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum SectionOrder {
    /// The order the inputs were given in. The default, and the only one
    /// that is reproducible by construction.
    #[default]
    Input,
    Reverse,
    /// Shuffled deterministically from this seed, so a link that misbehaves
    /// under one shuffle can be run again exactly.
    Shuffle(u64),
}
/// `-N`/`-n`: the old a.out "magic" layouts, still how a boot image or a
/// standalone binary asks for one compact segment instead of page-separated
/// text and data.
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

/// A positional input: an object/archive path, or a -l library reference.
/// Order is preserved — it determines symbol resolution precedence.
pub enum InputKind {
    /// A directly named input file. Borrowed from the leaked command line —
    /// on a many-object link these are thousands of paths, and owning them
    /// meant an allocation (and a UTF-8 revalidation per use) each. Kept as
    /// `str` so it doubles as the object's display name without conversion.
    File(&'static str),
    Lib(String),
    /// `-framework Foo`: resolved to `Foo.framework/Foo` (or its `.tbd` stub)
    /// under the framework search paths. Positional like `-l`, and for the
    /// same reason — which definition wins depends on where it appears.
    Framework(String),
}

pub struct Input {
    pub kind: InputKind,
    /// A plain positional file token from the expanded command line. Inputs
    /// synthesized by scripts or special options stay false, which keeps the
    /// rename-tolerant cache identity deliberately narrow.
    pub direct: bool,
    /// --as-needed was in effect: a resulting shared object is recorded as
    /// DT_NEEDED only if the link actually binds to one of its symbols.
    pub as_needed: bool,
    /// --whole-archive was in effect: every member of a resulting archive is
    /// pulled into the link unconditionally, not just on-demand.
    pub whole_archive: bool,
    /// `-weak_framework` / `-weak_library` / `-weak-l`: the dependency may be
    /// missing at runtime, so it is recorded as LC_LOAD_WEAK_DYLIB and every
    /// symbol taken from it is a weak import.
    pub weak: bool,
    /// `--start-lib` was in effect: this object is linked in only if it
    /// resolves something, exactly as an archive member would be.
    pub lazy: bool,
    /// `-b binary` was in effect: this input is a data file to embed, not
    /// an object to link — its bytes become a `.data` section with the
    /// `_binary_*_start`/`_end`/`_size` symbols around them.
    pub binary: bool,
    /// -Bstatic (a.k.a. -dn/-non_shared) was in effect: resolve this -l against
    /// lib<name>.a only, ignoring any lib<name>.so. Positional, toggled off by
    /// -Bdynamic. Compiler drivers (notably rustc) bracket their static rlibs
    /// this way while leaving system libraries dynamic.
    pub link_static: bool,
}

/// The .note.gnu.build-id descriptor to emit.
#[derive(Clone, PartialEq, Eq, Debug)]
pub enum BuildId {
    /// A content hash of the output, this many bytes (sha1 => 20, md5/uuid
    /// => 16). bald's hash is non-cryptographic — a build-id need only be a
    /// stable, well-distributed identifier — so the style just sets the length.
    Hash(usize),
    /// An explicit descriptor supplied as `--build-id=0x<hex>`, emitted
    /// verbatim (for reproducible builds that pin the id).
    Hex(Vec<u8>),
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

impl Bsymbolic {
    /// Whether a weak definition keeps its interposable binding.
    pub fn exempts_weak(self) -> bool {
        matches!(self, Bsymbolic::NonWeak | Bsymbolic::NonWeakFunctions)
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IcfArg {
    #[default]
    None,
    Safe,
    All,
}

/// Loader symbol-hash tables requested by `--hash-style`.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum HashStyle {
    Sysv,
    Gnu,
    #[default]
    Both,
}

pub struct Args {
    pub inputs: Vec<Input>,
    pub lib_dirs: Vec<PathBuf>,
    /// `-F`: where to look for `.framework` bundles, before the SDK defaults.
    pub framework_dirs: Vec<PathBuf>,
    pub output: PathBuf,
    pub entry: String,
    /// Omit the output symbol table (-s; implies --strip-debug).
    pub strip_all: bool,
    /// Omit .debug_* sections but keep the symbol table (-S).
    pub strip_debug: bool,
    /// Print per-phase timing to stderr.
    pub stats: bool,
    /// Discard unreferenced sections.
    pub gc_sections: bool,
    /// --icf=all|safe|none: fold identical executable sections. "safe"
    /// honors SHT_LLVM_ADDRSIG address-significance; "all" folds every
    /// identical body (function-pointer identity may legally change).
    pub icf: IcfArg,
    /// Forbid shared objects; prefer .a in -l search.
    pub static_mode: bool,
    /// PT_INTERP contents for dynamic executables.
    pub dynamic_linker: String,
    /// Produce a position-independent executable (ET_DYN, base 0).
    pub pie: bool,
    /// Fork so the caller returns as soon as the output is written
    /// (teardown happens in the orphaned child). On by default.
    pub fork: bool,
    /// Worker threads for the parallel phases (`--threads=N`, `--no-threads`).
    /// `None` selects the default policy (see `bald::pool`).
    pub threads: Option<usize>,
    /// Executable stack: Some(true/false) forces it; None auto-detects from
    /// input .note.GNU-stack sections (default non-executable).
    pub execstack: Option<bool>,
    /// What an undefined reference does: fail (the default),
    /// `--warn-unresolved-symbols`, or `--noinhibit-exec`.
    pub undef_action: UndefAction,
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
    /// `--warn-symbol-ordering`: say when a name in that file went unused.
    pub warn_symbol_ordering: bool,
    /// `--print-icf-sections`: report each section folded into another.
    pub print_icf_sections: bool,
    /// `--keep-unique=SYM`: the section defining SYM is not folded.
    pub keep_unique: Vec<String>,
    /// `--spare-program-headers=N`: leave N unused entries in the program
    /// header table for a post-link tool to fill in.
    pub spare_program_headers: u64,
    /// `--rosegment` (default) / `--no-rosegment`: whether read-only data
    /// gets a LOAD segment of its own or shares the executable one.
    pub rosegment: bool,
    /// `-N`/`-n`: one compact LOAD segment instead of page-separated ones.
    pub magic: Magic,
    /// `--verbose`: report the version and every file the link opens.
    pub verbose: bool,
    /// `--gc-keep-exported`: keep exported symbols alive under
    /// `--gc-sections` even when the output is an executable.
    pub gc_keep_exported: bool,
    /// `--ignore-unresolved-symbol=SYM`: this name being undefined is not an
    /// error and not a warning.
    pub ignore_unresolved: Vec<String>,
    /// Executable stack and RWX-segment diagnostics. Warning is the default,
    /// as in ld; the error forms fail the link.
    pub warn_execstack: bool,
    pub error_execstack: bool,
    pub warn_rwx_segments: bool,
    pub error_rwx_segments: bool,
    /// `-w`/`--no-warnings`.
    pub no_warnings: bool,
    /// `--audit`/`--depaudit`: audit libraries for this object (DT_AUDIT)
    /// and for its dependencies (DT_DEPAUDIT).
    pub audit: Vec<String>,
    pub depaudit: Vec<String>,
    /// `--filter`/`--auxiliary`: objects the loader consults for a symbol
    /// instead of (DT_FILTER) or before (DT_AUXILIARY) this one.
    pub filter: Vec<String>,
    pub auxiliary: Vec<String>,
    /// `--dependency-file=FILE`: write the make rule listing every input the
    /// link read, so a build system can re-run it when one changes.
    pub dependency_file: Option<PathBuf>,
    /// `--time-trace[=FILE]`: write a Chrome trace of the link's phases.
    /// `None` when off; the path defaults to `<output>.time-trace`.
    pub time_trace: Option<PathBuf>,
    /// `--time-trace-granularity=US`: drop trace events shorter than this.
    pub time_trace_granularity: u64,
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
    /// `--separate-debug-file[=FILE]`: move the debug sections into a file
    /// of their own and leave a `.gnu_debuglink` behind. `None` when off;
    /// the path defaults to `<output>.dbg`.
    pub separate_debug_file: Option<PathBuf>,
    /// `--reproduce=FILE`: write a tar holding every input and a response
    /// file, so the link can be re-run somewhere else.
    pub reproduce: Option<PathBuf>,
    /// Files read at parse time that are inputs to the link without being
    /// objects: linker scripts, version scripts, `--dynamic-list`,
    /// `--symbol-ordering-file`, `--retain-symbols-file`. `--reproduce` and
    /// `--dependency-file` both have to name them.
    pub aux_files: Vec<PathBuf>,
    /// `--orphan-handling`: what a section the script never named does.
    pub orphan_handling: OrphanHandling,
    /// `--print-gc-sections`: report each section `--gc-sections` removed.
    pub print_gc_sections: bool,
    /// The `-z` requests that carry a value: loader flag bits and the stack
    /// size.
    pub z_flags: ZFlags,
    /// `--just-symbols=FILE` (also `-R FILE`): take the symbols of another
    /// program as absolute addresses, without linking any of its content.
    pub just_symbols: Vec<String>,
    /// `--allow-shlib-undefined`: do not check that the shared libraries on
    /// the line can bind their own references. ld's default is to check for
    /// an executable and to skip it for a shared library, and so is this.
    pub allow_shlib_undefined: bool,
    /// `--fatal-warnings`: a link that warned did not succeed.
    pub fatal_warnings: bool,
    /// `--retain-symbols-file=FILE`: the only names `.symtab` keeps. The
    /// file is read at parse time so a missing one fails the command line,
    /// not the link.
    pub retain_symbols: Option<Vec<Vec<u8>>>,
    /// `--package-metadata=JSON`: emit a `.note.package` note carrying the
    /// distribution's description of what built this binary. A crash handler
    /// reads it out of the core dump to name the package to report against.
    pub package_metadata: Option<String>,
    /// Emit a .note.gnu.build-id note. `None` disables it; the style selects
    /// the descriptor (a content hash of N bytes, or an explicit value).
    pub build_id: Option<BuildId>,
    /// Place RELRO sections in a PT_GNU_RELRO segment (read-only after
    /// relocation). On by default, like modern distro linkers.
    pub relro: bool,
    /// Build `.eh_frame_hdr` and the PT_GNU_EH_FRAME segment that points at
    /// it. On by default; `--no-eh-frame-hdr` drops both, which is what
    /// freestanding images that supply their own unwinder ask for.
    pub eh_frame_hdr: bool,
    /// Resolve all relocations at load time (BIND_NOW); makes .got.plt RELRO
    /// too (full RELRO).
    pub now: bool,
    /// Pack R_*_RELATIVE dynamic relocations into the compact RELR bitmap
    /// (.relr.dyn / DT_RELR). -z pack-relative-relocs / --pack-dyn-relocs=relr.
    pub pack_relative_relocs: bool,
    /// Dynamic symbol hash tables to emit (`--hash-style=sysv|gnu|both`).
    pub hash_style: HashStyle,
    /// Compress output `.debug_*` sections into the ELF `SHF_COMPRESSED`
    /// format. --compress-debug-sections=zlib|zstd.
    pub compress_debug: DebugCompress,
    /// Build a shared library (ET_DYN, no interpreter, exported dynsym,
    /// undefined symbols permitted).
    pub shared: bool,
    /// DT_SONAME for a shared library (-soname / -h).
    pub soname: Option<String>,
    /// ld64's `-arch`: what the compiler driver asked for. Only consulted to
    /// pick a slice out of a universal ("fat") input, which must happen before
    /// any object is parsed; the link's own target arch still comes from the
    /// objects themselves.
    pub arch: Option<String>,
    /// ld64's `-dead_strip`: drop code nothing reaches.
    pub dead_strip: bool,
    /// ld64's `-bundle`: emit MH_BUNDLE rather than MH_DYLIB.
    pub bundle: bool,
    /// ld64's `-ObjC`: load archive members carrying Objective-C metadata
    /// whether or not anything references them.
    pub objc_load: bool,
    /// `-x` / `--discard-all`: omit local symbols from the output table.
    pub discard_locals: bool,
    /// `-undefined dynamic_lookup` (or `-flat_namespace`): a symbol nothing
    /// defines is bound by dyld at runtime instead of failing the link.
    pub undefined_dynamic: bool,
    /// `-flat_namespace`: resolve by name across all images rather than by
    /// (image, name).
    pub flat_namespace: bool,
    /// `-compatibility_version` / `-current_version`, as the packed
    /// `xxxx.yy.zz` LC_ID_DYLIB encoding. `None` keeps ld64's 1.0.0 default.
    pub compatibility_version: Option<u32>,
    pub current_version: Option<u32>,
    /// `-dependency_info <path>`: where to write the file Xcode reads back to
    /// decide what needs rebuilding.
    pub dependency_info: Option<PathBuf>,
    /// `-sectcreate <seg> <sect> <file>`: extra sections taken from files.
    pub sectcreate: Vec<(String, String, PathBuf)>,
    /// `-lto_library <path>`: the libLTO to compile bitcode inputs with.
    pub lto_library: Option<PathBuf>,
    /// `-alias <symbol> <alias>`: extra external names for existing symbols.
    pub aliases: Vec<(String, String)>,
    /// `-segprot <seg> <max> <init>`: protection overrides, as VM_PROT bits.
    pub segprot: Vec<(String, i32, i32)>,
    /// `-sectalign <seg> <sect> <n>`: minimum alignment, as a power of two.
    pub sectalign: Vec<(String, String, u32)>,
    /// `-order_file`: symbol names, in the order their code should be laid out.
    pub order_file: Option<Vec<String>>,
    /// `-unexported_symbols_list`: names that must not be external.
    pub unexported_symbols: Option<Vec<String>>,
    /// `-headerpad <hex>`: bytes to reserve after the load commands.
    pub headerpad: Option<u64>,
    /// `-headerpad_max_install_names`: reserve enough for every install name
    /// in the image to be rewritten to a maximum-length path.
    pub headerpad_max: bool,
    /// ld64's `-syslibroot`: the SDK root that default library search paths
    /// are taken relative to. The compiler driver passes this instead of an
    /// explicit `-L` for the SDK, so a link driven by `cc` finds nothing
    /// without it.
    pub syslibroot: Option<PathBuf>,
    /// GNU `--sysroot`: expands `-L=...`, `-L$SYSROOT/...`, and linker-script
    /// SEARCH_DIR entries using those spellings.
    pub sysroot: Option<PathBuf>,
    /// `-platform_version <platform> <min> <sdk>`, packed exactly as
    /// LC_BUILD_VERSION stores it: (platform id, minimum OS, SDK).
    pub platform_version: (u32, u32, u32),
    /// ld64's `-no_fixup_chains`: fall back to the classic LC_DYLD_INFO
    /// opcode streams. Chained fixups are the DEFAULT, as in ld64; this is the
    /// escape hatch, and the only thing that still exercises the opcode
    /// encoders.
    pub no_fixup_chains: bool,
    /// ld64's `-ignore_optimization_hints`: leave ARM64 LOH instruction
    /// sequences unrelaxed.
    pub ignore_optimization_hints: bool,
    /// `-exported_symbols_list` contents: the only names to export.
    pub exported_symbols: Option<Vec<String>>,
    /// Colon-joined DT_RUNPATH loader search paths (-rpath / -R).
    pub rpath: Vec<String>,
    /// Export every defined global symbol into the dynamic symbol table of an
    /// executable (-E / --export-dynamic), so a dlopen'd module or a DSO can
    /// bind back to the main program. Always true for a shared library.
    pub export_dynamic: bool,
    /// Parsed --version-script: controls which defined globals are exported and
    /// assigns them symbol versions.
    pub version_script: Option<bald_version_script::VersionScript>,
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
    /// --allow-multiple-definition: keep the first definition of a duplicated
    /// strong symbol instead of erroring.
    pub allow_multiple_def: bool,
    /// --defsym name=value: inject an absolute defined symbol.
    pub defsyms: Vec<(String, u64)>,
    /// --defsym name=other: define `name` as an alias of symbol `other`.
    pub defsym_aliases: Vec<(String, String)>,
    /// -Bsymbolic / -Bsymbolic-functions intra-library binding.
    pub bsymbolic: Bsymbolic,
    /// -u/--undefined/--require-defined: enter these as strong undefined
    /// references (forcing archive extraction; an unsatisfied one is an error).
    pub undefined: Vec<String>,
    /// --exclude-libs: archives whose symbols are not exported from a shared
    /// library's dynsym ("ALL" covers every archive).
    pub exclude_libs: Vec<String>,
    /// -z defs / --no-undefined: forbid undefined symbols in -shared links.
    pub no_undefined: bool,
    /// --section-start=NAME=ADDR, and the -Ttext/-Tdata/-Tbss spellings: an
    /// explicit virtual address for one output section. GNU ld gives such a
    /// section a LOAD segment of its own so the file offset stays compact
    /// while the address jumps, and Bald does the same.
    pub section_start: Vec<(String, u64)>,
    /// --spare-dynamic-tags=N: extra DT_NULL slots at the end of .dynamic,
    /// which post-link tools use to add tags without moving the section.
    pub spare_dynamic_tags: u64,
    /// --unresolved-symbols=<mode>.
    pub unresolved: Unresolved,
    /// -init/-fini: symbol whose address DT_INIT/DT_FINI carries.
    pub init: Option<String>,
    pub fini: Option<String>,
    /// --incremental: lay out .text-class sections with growth slack so
    /// future size-drifting edits can be patched in place. Deterministic;
    /// costs output size.
    pub incremental: bool,
    /// -Map <file>: write a link map.
    pub map_file: Option<PathBuf>,
    /// -M/--print-map: write the link map to stdout.
    pub print_map: bool,
    /// `-t`: name each input file as it is read.
    pub trace: bool,
    /// `-why_load`: name the symbol that caused each archive member to load.
    pub why_load: bool,
    /// -z max-page-size=N: loadable-segment alignment.
    pub max_page_size: Option<u64>,
    /// -Ttext-segment=<addr>: load address of the first segment (non-PIE).
    pub image_base: Option<u64>,
    /// `-T`/`--script`: the SECTIONS command of a linker script — which
    /// output section each input section joins, in what order, at what
    /// address (see `bald_script`), or, with INSERT, a block added to the
    /// linker's own layout. The rest of the script is applied while parsing
    /// the arguments: INPUT/GROUP entries join the input list, ENTRY()
    /// supplies the entry symbol when `-e` did not, SEARCH_DIR() the
    /// library path.
    pub script_sections: Option<std::sync::Arc<bald_script::Sections>>,
    /// `OUTPUT_FORMAT(...)` from a `-T` script: the target it was written
    /// for. Checked against the architecture the objects turn out to be,
    /// so a script for another machine is refused rather than half-applied.
    pub script_format: Option<String>,
    /// `FORCE_COMMON_ALLOCATION`: allocate common symbols even under `-r`.
    pub force_common: bool,
    /// `--why-live=<glob>`: for each matching symbol that survived
    /// `--gc-sections`, the chain of references that kept it.
    pub why_live: Vec<String>,
    /// `--dependent-libraries` (the default): add the libraries an object
    /// asks for in its `.deplibs` section, the way lld does.
    pub dependent_libraries: bool,
    /// `--no-gnu-unique`: write STB_GNU_UNIQUE symbols as ordinary globals,
    /// for a loader (or a `dlclose`-heavy program) that does not want the
    /// once-only semantics.
    pub gnu_unique: bool,
    /// `--use-android-relr-tags`: spell the RELR tags the way Android's
    /// loader learned them, before the generic ABI adopted the feature.
    pub android_relr_tags: bool,
    /// `--android-memtag-mode=<none|sync|async>` and the heap/stack
    /// switches: the `.note.android.memtag` note that tells Android's loader
    /// to run this program with memory tagging.
    pub memtag_mode: Option<MemtagMode>,
    pub memtag_heap: bool,
    pub memtag_stack: bool,
    /// `--execute-only`: the text segment is executable and not readable.
    pub execute_only: bool,
    /// `--undefined-glob=<pattern>`: `-u` over a glob, extracting every
    /// archive member that defines a matching symbol.
    pub undefined_glob: Vec<String>,
    /// `--error-limit=N`: how many of a list of errors to print (0: all).
    pub error_limit: usize,
    /// `--save-temps`: keep the LTO plugin's intermediate objects.
    pub save_temps: bool,
    /// `--call-graph-profile-sort`: order text sections by the call graph
    /// the objects carry in `.llvm.call-graph-profile`. On by default, as in
    /// lld — a link whose inputs have no such section pays nothing.
    pub call_graph_profile_sort: bool,
    /// `--call-graph-ordering-file=FILE`: the same graph, given as
    /// `<caller> <callee> <count>` lines instead of measured sections.
    pub call_graph_order: Vec<(String, String, u64)>,
    /// `--print-symbol-order=FILE`: write the order the call graph produced,
    /// in the form `--symbol-ordering-file` reads back.
    pub print_symbol_order: Option<PathBuf>,
    /// `--remap-inputs=<glob>=<file>` and `--remap-inputs-file=<file>`:
    /// rewrite an input path just before it is opened, so a link can be
    /// re-run against files that have moved.
    pub remap_inputs: Vec<(String, String)>,
    /// Bare `--unique`: every ORPHAN input section — one no linker script
    /// names — gets an output section of its own.
    pub unique_orphans: bool,
    /// riscv64 linker relaxation (`--no-relax` turns it off), and its
    /// gp-relative half on its own (`--no-relax-gp`). Both on by default, as
    /// in GNU ld. ld splits the gp form out because an access rewritten to
    /// read from `gp` is only correct if the program really does load that
    /// register. Neither means anything on a target that does not relax.
    pub relax: bool,
    pub relax_gp: bool,
    /// `--no-define-common` / `INHIBIT_COMMON_ALLOCATION`: do not give common
    /// symbols addresses. Only meaningful for a shared library, where they
    /// become imports the loader binds to whoever does define them — which is
    /// why ld rejects the option for anything else, and so does this.
    pub no_define_common: bool,
    /// `NOCROSSREFS` groups from a script: (to_only, output section names).
    pub no_cross_refs: Vec<(bool, Vec<Vec<u8>>)>,
    /// `--oformat binary`: write the loadable image itself — no ELF headers,
    /// sections laid out by load address — which is what a flash programmer
    /// takes and what `objcopy -O binary` produces from an ELF.
    pub oformat_binary: bool,
    /// `--print-memory-usage`: report how much of each MEMORY region the
    /// link spent.
    pub print_memory_usage: bool,
    /// `-y`/`--trace-symbol`: report every file that defines or references
    /// these names.
    pub trace_symbols: Vec<String>,
    /// `--cref`: print the cross-reference table.
    pub cref: bool,
    /// `--emit-relocs`/`-q`: keep the relocations in the output, rewritten
    /// against the output's sections and symbols. What the Linux kernel's
    /// build reads to relocate itself, and what any tool that wants to know
    /// where the linker patched needs.
    pub emit_relocs: bool,
    /// `--check-sections`: refuse an image whose allocated sections overlap.
    /// On by default, as in GNU ld — a script places sections by hand, and
    /// two of them landing on the same bytes is a mistake worth a name.
    pub check_sections: bool,
    /// --subsystem <name>: Windows PE subsystem (console/windows/...).
    pub subsystem: Option<String>,
    /// PE32+ optional-header controls. They are harmless for other formats
    /// and retain the Windows defaults until the corresponding GNU option is
    /// present.
    pub pe_stack_reserve: u64,
    pub pe_stack_commit: u64,
    pub pe_heap_reserve: u64,
    pub pe_heap_commit: u64,
    pub pe_os_version: (u16, u16),
    pub pe_image_version: (u16, u16),
    pub pe_subsystem_version: (u16, u16),
    pub pe_file_alignment: u32,
    pub pe_section_alignment: u32,
    /// `--pdb FILE`: emit a PE CodeView record and the matching PDB file.
    pub pdb: Option<PathBuf>,
    /// MinGW DLL side outputs and automatic export selection.
    pub out_implib: Option<PathBuf>,
    pub output_def: Option<PathBuf>,
    pub export_all_symbols: bool,
    /// Explicit PE exports from `/EXPORT:<spec>` or `--export <spec>`.
    /// Kept verbatim for the PE writer, which shares their grammar with
    /// object-embedded `.drectve` `/EXPORT:` records.
    pub pe_exports: Vec<String>,
    /// Module-definition inputs named explicitly with `/DEF:<path>`.
    /// They remain in `inputs` as well so input ordering, reproduction, and
    /// the ordinary no-input check continue to see the file.
    pub pe_definitions: Vec<PathBuf>,
    pub pe_large_address_aware: bool,
    /// `-nostdlib`: for PE, suppress libraries requested by COFF
    /// `/DEFAULTLIB:` directives. Compiler drivers already apply this option
    /// before invoking an ELF linker, so other backends need no extra action.
    pub no_default_libraries: bool,
    /// -r/--relocatable: merge inputs into one relocatable object instead of
    /// producing an executable image.
    pub relocatable: bool,
    /// -plugin <path>: the LTO plugin shared object (GCC's liblto_plugin.so
    /// or LLVM's LLVMgold.so). collect2 passes this on every link.
    pub plugin: Option<String>,
    /// -plugin-opt=<opt> arguments forwarded to the plugin verbatim.
    pub plugin_opts: Vec<String>,
}

/// `--android-memtag-mode`: how the kernel should report a tag mismatch.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum MemtagMode {
    None,
    Sync,
    Async,
}

impl MemtagMode {
    /// The value the note carries, from Android's `NT_ANDROID_TYPE_MEMTAG`.
    pub fn bits(self) -> u32 {
        match self {
            MemtagMode::None => 0,
            MemtagMode::Async => 1,
            MemtagMode::Sync => 2,
        }
    }
}
/// One -z keyword (spaced or glued form).
/// The `-z` requests that are not simple booleans: bits for the loader and
/// the stack size, gathered so `handle_z` keeps one parameter instead of
/// three more.
#[derive(Default)]
pub struct ZFlags {
    /// DT_FLAGS_1 bits asked for by name (`-z nodelete`, `-z interpose`, ...).
    pub dt_flags_1: u64,
    /// DT_FLAGS bits that come with them (`-z origin` sets DF_ORIGIN too).
    pub dt_flags: u64,
    /// `-z stack-size=N`: PT_GNU_STACK's p_memsz, the stack the loader
    /// should give this program.
    pub stack_size: Option<u64>,
}
