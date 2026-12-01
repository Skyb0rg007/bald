#![forbid(unsafe_code)]
pub mod saved;
pub mod thin_outputs;
pub mod trace;
use bald_wasm_binary::build_id;
use std::borrow::Cow;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;

pub fn names_stdout(path: &std::path::Path) -> bool {
    matches!(path.to_str(), Some("-" | "/dev/stdout" | "/dev/fd/1" | "/proc/self/fd/1"))
}
/// What the link produces. wasm-ld rejects `--shared --pie` and `-r -pie`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum OutputKind {
    Executable,
    Pie,
    Shared,
    Relocatable,
    /// `-r --shared`: a relocatable object that keeps PIC code.
    RelocatableShared,
}
/// How threads share the module's memory. wasm-ld rejects
/// `--shared-memory` with `--cooperative-threading`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Threading {
    Single,
    /// `--shared-memory`.
    SharedMemory,
    /// `--cooperative-threading`.
    Cooperative,
}
/// `--unresolved-symbols`: what becomes of a symbol nothing defines.
/// `--warn-unresolved-symbols` and `--import-undefined` are separate.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Unresolved {
    ReportAll,
    IgnoreAll,
    ImportDynamic,
}
#[derive(Clone, Debug)]
pub struct Options {
    pub input_trace: Option<std::sync::Arc<trace::Trace>>,
    pub output: PathBuf,
    /// Link-owned dependency-keyed relocation results for structural relinks.
    pub replan: Option<std::sync::Arc<bald_relink_reuse::Session>>,
    /// Archive-order graphs proved independently of whole-output reuse.
    pub archive_order_reuse: Option<std::sync::Arc<bald_relink_reuse::Session>>,
    pub reproduce: Option<PathBuf>,
    pub dependency_file: Option<PathBuf>,
    pub report_transaction: Option<std::sync::Arc<bald_output_io::OutputTransaction>>,
    pub thin_outputs: Option<std::sync::Arc<thin_outputs::ThinOutputs>>,
    pub command_line: Vec<String>,
    pub aux_files: Vec<PathBuf>,
    /// FNV-1a over the contents the parser read from `aux_files`, folded
    /// into the relink key: the cache records those files' identities
    /// later, so an edit in between must not pass as what this link read.
    pub aux_hash: u64,
    /// Candidates a `-l` search tried before the one it found: creating one
    /// would change the link.
    pub library_misses: Vec<PathBuf>,
    pub verbose: bool,
    pub trace: bool,
    pub time: bool,
    /// `--stats`: say how a relink reused the previous output, or why not.
    pub stats: bool,
    /// `--cache=0|PATH`, which `bald_env::cache` prefers to `BALD_CACHE`.
    pub cache: Option<String>,
    /// Let a one-shot process record its incremental cache after returning.
    pub fork: bool,
    /// Positions of process-control flags, which do not affect link outputs.
    pub relink_ignored_args: Vec<usize>,
    /// Record where each object's chunks went, for a later patch. Set by
    /// the link, not by an option.
    pub record_patch: bool,
    /// `--incremental`: pad function bodies so a later patch can grow them.
    pub incremental: bool,
    pub time_trace: Option<PathBuf>,
    pub map: Option<PathBuf>,
    pub print_map: bool,
    pub trace_symbols: HashSet<String>,
    pub why_extract: Option<PathBuf>,
    pub print_gc: bool,
    pub build_id: Option<build_id::BuildId>,
    pub output_kind: OutputKind,
    pub emit_relocs: bool,
    pub symbolic: bool,
    pub wrap: BTreeSet<String>,
    /// The `--wrap` names in command-line order, without repeats: wasm-ld
    /// adds their symbols, so extracts archive members, in this order.
    pub wrap_order: Vec<String>,
    pub check_features: bool,
    pub features: Option<BTreeSet<String>>,
    pub extra_features: BTreeSet<String>,
    pub merge_data_segments: bool,
    pub optimize: u8,
    pub allow_multiple_definition: bool,
    pub no_inhibit_exec: bool,
    pub keep_sections: HashSet<String>,
    pub soname: Option<String>,
    pub demangle: bool,
    pub runtime_paths: Vec<String>,
    pub lto_library: Option<PathBuf>,
    pub lto_backend: Option<PathBuf>,
    pub lto_adapter: bald_llvm_lto_adapter::adapter::Options,
    /// Private LLVM stage paths, published with the image after a successful link.
    pub saved_lto: Option<std::sync::Arc<saved::Saved>>,
    pub lto_optimization: Option<u8>,
    pub lto_threads: Option<usize>,
    pub lto_object: Option<PathBuf>,
    pub lto_cache: Option<PathBuf>,
    pub llvm_args: Vec<String>,
    pub memory64: Option<bool>,
    pub threading: Threading,
    pub initial_heap: u64,
    pub page_size: u64,
    pub no_growable_memory: bool,
    pub strip_debug: bool,
    pub compress_relocations: bool,
    pub strip_all: bool,
    pub inputs: Vec<(PathBuf, bool)>,
    /// The argument tokens (address, length) the parser took as direct path
    /// inputs, for the relink key that lets those paths change.
    pub direct_inputs: Vec<(usize, usize)>,
    pub lazy_inputs: HashSet<usize>,
    /// Inputs named in a static link mode (`-Bstatic`, or a non-PIC link).
    pub static_inputs: HashSet<usize>,
    pub exports: Vec<String>,
    pub undefined: Vec<String>,
    pub export_dynamic: bool,
    pub export_all: bool,
    pub export_if_defined: Vec<String>,
    pub import_memory: Option<(String, String)>,
    pub export_memory: Option<String>,
    pub export_table: bool,
    pub import_table: bool,
    pub table_base: u64,
    pub growable_table: bool,
    pub entry: Option<String>,
    pub allow_undefined: bool,
    pub unresolved: Unresolved,
    pub warn_unresolved: bool,
    pub error_limit: usize,
    pub color_diagnostics: bool,
    pub check_shared_signatures: bool,
    pub fatal_warnings: bool,
    pub no_warnings: bool,
    pub allowed_undefined: HashSet<String>,
    pub gc: bool,
    pub stack_size: u64,
    pub stack_first: bool,
    pub global_base: Option<u64>,
    pub threads: Option<usize>,
    pub initial_memory: Option<u64>,
    pub max_memory: Option<u64>,
}
impl Options {
    /// Resolve a requested trace lazily; default names retain the output's extension.
    pub fn time_trace_file(&self) -> Option<Cow<'_, std::path::Path>> {
        self.time_trace.as_deref().map(|path| {
            if path.as_os_str().is_empty() {
                let mut name = self.output.as_os_str().to_owned();
                name.push(".time-trace.json");
                Cow::Owned(PathBuf::from(name))
            } else {
                Cow::Borrowed(path)
            }
        })
    }

    pub fn write_report(&self, path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
        if let Some(transaction) = &self.report_transaction {
            return bald_output_io::write_artifact(path, bytes, transaction);
        }
        let transaction = bald_output_io::OutputTransaction::default();
        bald_output_io::write_artifact(path, bytes, &transaction)?;
        transaction.commit()?;
        Ok(())
    }

    pub fn trace_line(&self, line: String) {
        if let Some(trace) = &self.input_trace {
            trace.push(line);
        } else {
            trace::print_line(&line);
        }
    }
    pub fn trace_weak_definition(&self, name: &str, weak: bool) {
        if weak && self.trace_symbols.contains(name) {
            self.trace_line(format!("<internal>: definition of undefined_weak:{name}"));
        }
    }
    pub fn keep_custom(&self, name: &str) -> bool {
        !matches!(name, ".llvmbc" | ".llvmcmd")
            && !((self.strip_all || self.strip_debug) && name.starts_with(".debug_"))
    }
    pub fn keep_metadata(&self, name: &str) -> bool {
        !self.strip_all || self.keep_sections.contains(name)
    }
    /// Whether the image keeps room in the file for a re-placing patch
    /// (`bald_wasm_room`): an `--incremental` executable with no map.
    pub fn reserves_room(&self) -> bool {
        self.incremental && !self.relocatable() && !self.emit_relocs && !self.pic() && self.map.is_none()
    }

    /// Whether it keeps room in memory too, after its data: only where the
    /// stack comes first (it would follow the data otherwise) and the
    /// memory's size is not given.
    pub fn reserves_memory_room(&self) -> bool {
        self.reserves_room() && self.stack_first && self.initial_memory.is_none() && self.max_memory.is_none()
    }

    /// The arguments of `argv` that named direct inputs, in order.
    pub fn direct_input_args<'a>(&self, argv: &[&'a str]) -> Vec<&'a str> {
        let direct: std::collections::HashSet<_> = self.direct_inputs.iter().copied().collect();
        argv.iter().copied().filter(|arg| direct.contains(&(arg.as_ptr() as usize, arg.len()))).collect()
    }

    pub fn relink_args<'a>(&self, argv: &'a [&'a str]) -> Cow<'a, [&'a str]> {
        if self.relink_ignored_args.is_empty() {
            return Cow::Borrowed(argv);
        }
        let mut ignored = self.relink_ignored_args.iter().copied().peekable();
        Cow::Owned(
            argv.iter()
                .copied()
                .enumerate()
                .filter_map(|(index, arg)| if ignored.next_if_eq(&index).is_some() { None } else { Some(arg) })
                .collect(),
        )
    }

    pub fn relocatable(&self) -> bool {
        matches!(self.output_kind, OutputKind::Relocatable | OutputKind::RelocatableShared)
    }
    /// `--shared`, alone or with `-r`.
    pub fn shared(&self) -> bool {
        matches!(self.output_kind, OutputKind::Shared | OutputKind::RelocatableShared)
    }
    pub fn pie(&self) -> bool {
        self.output_kind == OutputKind::Pie
    }
    pub fn pic(&self) -> bool {
        self.shared() || self.pie()
    }
    pub fn shared_memory(&self) -> bool {
        self.threading == Threading::SharedMemory
    }
    /// `--cooperative-threading`: TLS as with shared memory, through
    /// `__wasm_get_tls_base`/`__wasm_set_tls_base` and in unshared memory.
    pub fn cooperative_threading(&self) -> bool {
        self.threading == Threading::Cooperative
    }
    /// `--unresolved-symbols=report-all`, the default.
    pub fn reports_unresolved(&self) -> bool {
        self.unresolved == Unresolved::ReportAll
    }
    /// `--unresolved-symbols=ignore-all`, or `--allow-undefined`.
    pub fn ignore_undefined(&self) -> bool {
        self.unresolved == Unresolved::IgnoreAll
    }
    /// `--unresolved-symbols=import-dynamic`.
    pub fn import_dynamic(&self) -> bool {
        self.unresolved == Unresolved::ImportDynamic
    }
    /// wasm-ld looks up the command destructor dispatcher only when input
    /// code and explicit exports leave constructor dispatch to the linker.
    pub fn command_dtors(&self, ctors_used: bool) -> bool {
        !self.relocatable()
            && !self.shared()
            && !ctors_used
            && self.entry.as_deref() != Some("__wasm_call_ctors")
            && !self.exports.iter().chain(&self.export_if_defined).any(|name| name == "__wasm_call_ctors")
    }
    /// As in wasm-ld, shared memory and cooperative threading give each
    /// thread its own TLS block, which `__wasm_init_tls` initializes.
    pub fn multithreaded(&self) -> bool {
        match self.threading {
            Threading::Single => false,
            Threading::SharedMemory | Threading::Cooperative => true,
        }
    }
    /// The linker's stack pointer: with cooperative threading, the
    /// immutable value each thread's stack pointer starts from.
    pub fn stack_pointer(&self) -> SyntheticGlobal {
        if self.cooperative_threading() { SyntheticGlobal::InitStackPointer } else { SyntheticGlobal::StackPointer }
    }
    pub fn stack_pointer_name(&self) -> &'static str {
        self.stack_pointer().name()
    }
    /// The linker's TLS base global: with cooperative threading, the main
    /// thread's TLS block, which code reaches through `__wasm_get_tls_base`.
    pub fn tls_base(&self) -> SyntheticGlobal {
        if self.cooperative_threading() { SyntheticGlobal::InitTlsBase } else { SyntheticGlobal::TlsBase }
    }
    pub fn tls_base_name(&self) -> &'static str {
        self.tls_base().name()
    }
    /// Whether `__wasm_apply_global_relocs` sets `__tls_base`. PIC TLS
    /// without shared memory is in the module's own data, at
    /// `__memory_base` plus the TLS block's offset, so bald-wasm-imports
    /// makes that synthetic global mutable.
    pub fn startup_tls_base(&self, synthetic_globals: &[(SyntheticGlobal, bool)]) -> bool {
        self.pic()
            && !self.shared_memory()
            && (synthetic_globals.iter()).any(|&(global, mutable)| mutable && global == SyntheticGlobal::TlsBase)
    }
    /// Whether the module can have `__wasm_apply_data_relocs`: PIC output and
    /// dynamic imports. As in current wasm-ld, image layout drops it when it
    /// would apply no relocation.
    pub fn apply_data_relocs(&self) -> bool {
        self.pic() || self.import_dynamic()
    }
}
impl Default for Options {
    fn default() -> Self {
        Self {
            input_trace: None,
            replan: None,
            archive_order_reuse: None,
            output: "a.out.wasm".into(),
            reproduce: None,
            dependency_file: None,
            report_transaction: None,
            thin_outputs: None,
            command_line: vec![],
            aux_files: vec![],
            aux_hash: 0,
            library_misses: vec![],
            verbose: false,
            trace: false,
            time: false,
            stats: false,
            cache: None,
            fork: true,
            relink_ignored_args: Vec::new(),
            record_patch: false,
            incremental: false,
            time_trace: None,
            map: None,
            print_map: false,
            trace_symbols: Default::default(),
            why_extract: None,
            print_gc: false,
            build_id: None,
            output_kind: OutputKind::Executable,
            emit_relocs: false,
            symbolic: false,
            wrap: Default::default(),
            wrap_order: Vec::new(),
            check_features: true,
            features: None,
            extra_features: Default::default(),
            merge_data_segments: true,
            optimize: 1,
            allow_multiple_definition: false,
            no_inhibit_exec: false,
            keep_sections: Default::default(),
            soname: None,
            demangle: true,
            runtime_paths: vec![],
            lto_library: None,
            saved_lto: None,
            lto_backend: None,
            lto_adapter: Default::default(),
            lto_optimization: None,
            lto_threads: None,
            lto_object: None,
            lto_cache: None,
            llvm_args: vec![],
            memory64: None,
            threading: Threading::Single,
            initial_heap: 0,
            page_size: 65536,
            no_growable_memory: false,
            strip_debug: false,
            compress_relocations: false,
            strip_all: false,
            inputs: vec![],
            direct_inputs: vec![],
            lazy_inputs: Default::default(),
            static_inputs: Default::default(),
            exports: vec![],
            undefined: vec![],
            export_dynamic: false,
            export_all: false,
            export_if_defined: vec![],
            import_memory: None,
            export_memory: Some("memory".into()),
            export_table: false,
            import_table: false,
            table_base: 1,
            growable_table: false,
            entry: Some("_start".into()),
            allow_undefined: false,
            unresolved: Unresolved::ReportAll,
            warn_unresolved: false,
            error_limit: 20,
            color_diagnostics: false,
            check_shared_signatures: true,
            fatal_warnings: false,
            no_warnings: false,
            allowed_undefined: Default::default(),
            gc: true,
            stack_size: 65536,
            // As in current wasm-ld, the stack sits below static data.
            stack_first: true,
            global_base: None,
            threads: None,
            initial_memory: None,
            max_memory: None,
        }
    }
}

/// A global the linker defines itself.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyntheticGlobal {
    StackPointer,
    /// Cooperative threading's immutable initial stack pointer.
    InitStackPointer,
    TlsBase,
    /// Cooperative threading's main-thread TLS block.
    InitTlsBase,
    TlsSize,
    TlsAlign,
    MemoryBase,
    TableBase,
}

impl SyntheticGlobal {
    pub const fn name(self) -> &'static str {
        match self {
            Self::StackPointer => "__stack_pointer",
            Self::InitStackPointer => "__init_stack_pointer",
            Self::TlsBase => "__tls_base",
            Self::InitTlsBase => "__init_tls_base",
            Self::TlsSize => "__tls_size",
            Self::TlsAlign => "__tls_align",
            Self::MemoryBase => "__memory_base",
            Self::TableBase => "__table_base",
        }
    }
    /// The synthetic global a symbol name refers to, if any.
    pub fn of(name: &str) -> Option<Self> {
        Some(match name {
            "__stack_pointer" => Self::StackPointer,
            "__init_stack_pointer" => Self::InitStackPointer,
            "__tls_base" => Self::TlsBase,
            "__init_tls_base" => Self::InitTlsBase,
            "__tls_size" => Self::TlsSize,
            "__tls_align" => Self::TlsAlign,
            "__memory_base" => Self::MemoryBase,
            "__table_base" => Self::TableBase,
            _ => return None,
        })
    }
}

/// The ABI definitions a relocatable output's symbol table lists before
/// every input's, in this order; an output's `abi_exports` sets bit `n` for
/// the `n`th when an explicit export or the entry requests it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AbiSymbol {
    CallCtors,
    StackPointer,
    TlsBase,
    TlsSize,
    TlsAlign,
    InitTls,
}

impl AbiSymbol {
    pub const ALL: [Self; 6] =
        [Self::CallCtors, Self::StackPointer, Self::TlsBase, Self::TlsSize, Self::TlsAlign, Self::InitTls];

    pub const fn bit(self) -> u8 {
        1 << self as u8
    }
    pub fn name(self, opts: &Options) -> &'static str {
        match self {
            Self::CallCtors => "__wasm_call_ctors",
            Self::StackPointer => opts.stack_pointer_name(),
            Self::TlsBase => opts.tls_base_name(),
            Self::TlsSize => SyntheticGlobal::TlsSize.name(),
            Self::TlsAlign => SyntheticGlobal::TlsAlign.name(),
            Self::InitTls => "__wasm_init_tls",
        }
    }
    /// Whether the output has this definition at all.
    pub fn present(self, opts: &Options) -> bool {
        match self {
            Self::CallCtors => true,
            Self::StackPointer => !opts.pic(),
            Self::TlsBase | Self::TlsSize | Self::TlsAlign | Self::InitTls => opts.multithreaded(),
        }
    }
    /// The definition an exported `name` is, if it is one.
    pub fn of(name: &str, opts: &Options) -> Option<Self> {
        Self::ALL.into_iter().find(|abi| abi.name(opts) == name)
    }
}

/// The shared-memory TLS synthetics garbage collection drops, which
/// `--print-gc-sections` reports as wasm-ld names them.
#[derive(Clone, Debug, Default)]
pub struct CollectedTls {
    /// `__wasm_init_tls`.
    pub init_tls: bool,
    pub globals: Vec<SyntheticGlobal>,
}

/// A function the linker writes itself, which a command module may export
/// through a wrapper.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum SyntheticFunction {
    InitTls,
    ApplyDataRelocs,
}

impl SyntheticFunction {
    pub const fn name(self) -> &'static str {
        match self {
            Self::InitTls => "__wasm_init_tls",
            Self::ApplyDataRelocs => "__wasm_apply_data_relocs",
        }
    }
    pub fn of(name: &str) -> Option<Self> {
        match name {
            "__wasm_init_tls" => Some(Self::InitTls),
            "__wasm_apply_data_relocs" => Some(Self::ApplyDataRelocs),
            _ => None,
        }
    }
}

/// A data address the linker defines for code to refer to.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LinkerSymbol {
    HeapBase,
    HeapEnd,
    DataEnd,
    GlobalBase,
    StackLow,
    StackHigh,
    DsoHandle,
    FirstPageEnd,
    RodataStart,
    RodataEnd,
}

impl LinkerSymbol {
    pub const fn name(self) -> &'static str {
        match self {
            Self::HeapBase => "__heap_base",
            Self::HeapEnd => "__heap_end",
            Self::DataEnd => "__data_end",
            Self::GlobalBase => "__global_base",
            Self::StackLow => "__stack_low",
            Self::StackHigh => "__stack_high",
            Self::DsoHandle => "__dso_handle",
            Self::FirstPageEnd => "__wasm_first_page_end",
            Self::RodataStart => "__rodata_start",
            Self::RodataEnd => "__rodata_end",
        }
    }
    pub fn of(name: &str) -> Option<Self> {
        Some(match name {
            "__heap_base" => Self::HeapBase,
            "__heap_end" => Self::HeapEnd,
            "__data_end" => Self::DataEnd,
            "__global_base" => Self::GlobalBase,
            "__stack_low" => Self::StackLow,
            "__stack_high" => Self::StackHigh,
            "__dso_handle" => Self::DsoHandle,
            "__wasm_first_page_end" => Self::FirstPageEnd,
            "__rodata_start" => Self::RodataStart,
            "__rodata_end" => Self::RodataEnd,
            _ => return None,
        })
    }
}
