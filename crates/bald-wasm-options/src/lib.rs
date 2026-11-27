#![forbid(unsafe_code)]
pub mod saved;
pub mod trace;
use bald_wasm_binary::build_id;
use std::collections::{BTreeSet, HashSet};
use std::path::PathBuf;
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
    pub fn stack_pointer_name(&self) -> &'static str {
        if self.cooperative_threading() { "__init_stack_pointer" } else { "__stack_pointer" }
    }
    /// The linker's TLS base global: with cooperative threading, the main
    /// thread's TLS block, which code reaches through `__wasm_get_tls_base`.
    pub fn tls_base_name(&self) -> &'static str {
        if self.cooperative_threading() { "__init_tls_base" } else { "__tls_base" }
    }
    /// Whether `__wasm_apply_global_relocs` sets `__tls_base`. PIC TLS
    /// without shared memory is in the module's own data, at
    /// `__memory_base` plus the TLS block's offset, so bald-wasm-imports
    /// makes that synthetic global mutable.
    pub fn startup_tls_base(&self, synthetic_globals: &[(String, bool)]) -> bool {
        self.pic()
            && !self.shared_memory()
            && (synthetic_globals.iter()).any(|(name, mutable)| *mutable && name == "__tls_base")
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
            command_line: vec![],
            aux_files: vec![],
            aux_hash: 0,
            library_misses: vec![],
            verbose: false,
            trace: false,
            time: false,
            stats: false,
            cache: None,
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
