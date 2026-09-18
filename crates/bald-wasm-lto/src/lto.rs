//! Keep bitcode selection lazy and reuse bald's LLVM full/ThinLTO code generator.
use anyhow::{Context, Result, ensure};
use bald_llvm_lto::{CompileOptions, Session, wasm_metadata::Metadata};
use hashbrown::HashSet;
use std::borrow::Cow;

// Keep cheap runtime closures eager, but do not nearly double a small program
// speculatively. Larger closures must fit within half the already selected IR.
// This is a work budget, not a correctness condition: declined speculation
// retains the ordinary post-codegen extraction/recompilation path.
pub fn preselect_runtime(input_bytes: usize, runtime_bytes: usize) -> bool {
    runtime_bytes <= 64 * 1024 || runtime_bytes <= input_bytes / 2
}

fn worker_threads(opts: &crate::Options, pool_width: usize) -> usize {
    opts.lto_threads.or(opts.threads).unwrap_or(pool_width)
}

pub struct NativeDefinition {
    pub rank: u8,
    pub order: usize,
}

pub struct Resolution<'a> {
    pub native: &'a hashbrown::HashMap<String, NativeDefinition>,
    pub input_order: &'a hashbrown::HashMap<String, usize>,
    pub visible: &'a hashbrown::HashSet<String>,
}

pub struct Lto<'a> {
    session: Option<Session>,
    metadata_reader: Option<bald_llvm_lto::wasm_metadata::Reader>,
    library: Option<std::path::PathBuf>,
    worker: Option<Option<std::path::PathBuf>>,
    io_ranges: bool,
    ordered_symbols: bool,
    packed_symbols: bool,
    in_process: bool,
    memory64: Option<bool>,
    inputs: Vec<(&'a [u8], Metadata<'a>)>,
    names: Vec<String>,
    extraction_symbols: bald_archive_extract::IdState,
    extraction_pending: HashSet<usize>,
    extraction_processed: usize,
    pub dirty: bool,
    pub generated: Vec<usize>,
    pub winning_bitcode: HashSet<String>,
}
impl<'a> Default for Lto<'a> {
    fn default() -> Self {
        Self::new()
    }
}

impl<'a> Lto<'a> {
    pub fn new() -> Self {
        Self {
            session: None,
            metadata_reader: None,
            library: None,
            worker: None,
            io_ranges: false,
            ordered_symbols: false,
            packed_symbols: false,
            in_process: false,
            memory64: None,
            inputs: vec![],
            names: vec![],
            extraction_symbols: Default::default(),
            extraction_pending: HashSet::new(),
            extraction_processed: 0,
            dirty: false,
            generated: vec![],
            winning_bitcode: HashSet::new(),
        }
    }
    fn session(&mut self, opts: &crate::Options) -> Result<&Session> {
        if self.session.is_none() {
            let legacy_override = opts.lto_library.is_some()
                || opts.lto_worker.executable.is_some()
                || std::env::var_os("BALD_LTO_WORKER").is_some();
            ensure!(
                opts.lto_backend.is_none() || !legacy_override,
                "--lto-backend cannot be combined with --lto-library, --lto-worker or BALD_LTO_WORKER"
            );
            let backend = bald_llvm_lto::worker::Backend::discover(
                opts.lto_backend.as_deref(),
                legacy_override,
            )?;
            let path = if let Some(backend) = &backend {
                backend.library.clone()
            } else if let Some(path) = &opts.lto_library {
                path.clone()
            } else {
                bald_llvm_lto::discovery::find(
                    &std::env::var_os("PATH").unwrap_or_default(),
                    &["LTO.dll", "../lib/libLTO.so", "../lib/libLTO.dylib"],
                    |path| path.is_file(),
                    |clang| clang.canonicalize().ok(),
                )
                .map(|found| found.path)
                .context("LLVM bitcode requires the matching libLTO; pass --lto-library=PATH")?
            };
            let mut args = opts.llvm_args.clone();
            if let Some(level) = opts.lto_optimization {
                args.push(format!("-O{level}"));
            }
            self.session = Some(Session::open_with_options(&path, &args)?);
            if let Some(backend) = backend {
                backend.validate(&self.session.as_ref().unwrap().version()?)?;
                if let Some(path) = &backend.wasm_metadata {
                    self.metadata_reader = Some(bald_llvm_lto::wasm_metadata::Reader::open(
                        path,
                        &self.session.as_ref().unwrap().version()?,
                    )?);
                }
                if opts.verbose {
                    eprintln!(
                        "bald-wasm: using LTO backend {}",
                        backend.manifest.display()
                    );
                }
                self.worker = Some(Some(backend.executable));
                self.io_ranges = backend.io_ranges;
                self.ordered_symbols = backend.ordered_symbols;
                self.packed_symbols = backend.packed_symbols;
                self.in_process = backend.in_process;
            }
            self.library = Some(path);
        }
        Ok(self.session.as_ref().unwrap())
    }
    pub fn metadata(&mut self, bytes: &'a [u8], opts: &crate::Options) -> Result<Metadata<'a>> {
        self.session(opts)?;
        let cached = self
            .metadata_reader
            .as_ref()
            .map(|reader| reader.read(bytes))
            .transpose()?
            .flatten();
        let metadata = match cached {
            Some(metadata) => metadata,
            None => self
                .session
                .as_ref()
                .unwrap()
                .metadata(bytes)?
                .map_names(Cow::Owned),
        };
        Self::validate_metadata(metadata)
    }
    fn validate_metadata(mut metadata: Metadata<'a>) -> Result<Metadata<'a>> {
        ensure!(
            [b"wasm32".as_slice(), b"wasm64".as_slice()]
                .iter()
                .any(|prefix| metadata.triple == *prefix
                    || metadata.triple.starts_with(&[*prefix, b"-"].concat())),
            "LTO requires a WebAssembly target triple"
        );
        // libLTO reports internal alias targets as well as linker-visible
        // symbols. Their names are module-local and must not participate in
        // archive extraction, duplicate checks, or cross-module resolution.
        // Hidden symbols, in contrast, still have external linkage.
        metadata
            .symbols
            .retain(|(_, flags)| flags & 0x3800 != 0x800);
        Ok(metadata)
    }

    pub fn add(&mut self, name: &str, bytes: &'a [u8], opts: &crate::Options) -> Result<()> {
        let metadata = self.metadata(bytes, opts)?;
        self.add_metadata(name, bytes, metadata, opts)
    }
    pub fn add_metadata(
        &mut self,
        name: &str,
        bytes: &'a [u8],
        metadata: Metadata<'a>,
        opts: &crate::Options,
    ) -> Result<()> {
        let memory64 = metadata.triple.starts_with(b"wasm64");
        ensure!(
            self.memory64.is_none_or(|width| width == memory64)
                && opts.memory64.is_none_or(|width| width == memory64),
            "memory width mismatch in LTO input"
        );
        self.memory64 = Some(memory64);
        self.inputs.push((bytes, metadata));
        self.names.push(name.into());
        self.dirty = true;
        Ok(())
    }
    pub fn has_symbol(&self, name: &str) -> bool {
        self.inputs
            .iter()
            .any(|(_, m)| m.symbols.iter().any(|(n, _)| n.as_ref() == name.as_bytes()))
    }
    pub fn has_definition(&self, name: &str) -> bool {
        self.inputs.iter().any(|(_, metadata)| {
            metadata.symbols.iter().any(|(symbol, flags)| {
                symbol.as_ref() == name.as_bytes() && !matches!(flags & 0x700, 0x400 | 0x500)
            })
        })
    }
    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }
    pub fn has_extraction_definition(&self, id: usize) -> bool {
        self.extraction_symbols.is_defined(id)
    }
    pub fn runtime_libcalls(&self, first_input: Option<usize>) -> Result<Vec<String>> {
        match (self.metadata_reader.as_ref(), self.inputs.first()) {
            (Some(reader), Some((_, metadata))) => reader.runtime_libcalls(
                &metadata.triple,
                &first_input.map_or_else(Vec::new, |first| {
                    self.inputs[first..]
                        .iter()
                        .map(|(bytes, _)| *bytes)
                        .collect::<Vec<_>>()
                }),
            ),
            _ => Ok(Vec::new()),
        }
    }
    pub fn input_bytes(&self) -> usize {
        self.inputs.iter().map(|(bytes, _)| bytes.len()).sum()
    }
    pub fn extend_needed(
        &mut self,
        names: &mut crate::names::Names<'_>,
        needed: &mut HashSet<usize>,
        rebuild: bool,
    ) -> Result<()> {
        if !self.dirty {
            return Ok(());
        }
        // Selected bitcode only accumulates, even when generated native objects
        // are retired. Intern each module's extraction symbols once; native
        // presence and wrapping still use the caller's full recomputation.
        for (_, metadata) in &self.inputs[self.extraction_processed..] {
            for (name, flags) in &metadata.symbols {
                match flags & 0x700 {
                    0x500 => (), // Weak references do not pull archive members.
                    0x400 => {
                        let id = names.intern(std::str::from_utf8(name)?);
                        if self.extraction_symbols.reference(id)?
                            && !self.extraction_symbols.is_defined(id)
                        {
                            self.extraction_pending.insert(id);
                            if !rebuild {
                                needed.insert(id);
                            }
                        }
                    }
                    _ => {
                        let id = names.intern(std::str::from_utf8(name)?);
                        self.extraction_symbols.add_definitions([id])?;
                        self.extraction_pending.remove(&id);
                        if !rebuild {
                            needed.remove(&id);
                        }
                    }
                }
            }
        }
        self.extraction_processed = self.inputs.len();
        // Definitions in selected IR only accumulate. Do not reconstruct the
        // frontier from every historical reference after each archive member.
        if rebuild {
            needed.extend(&self.extraction_pending);
        }
        needed.retain(|name| !self.extraction_symbols.is_defined(*name));
        Ok(())
    }
    pub fn compile(
        &mut self,
        opts: &crate::Options,
        pool_width: usize,
        resolution: Resolution<'_>,
        skipped: &[String],
        diagnostics: &bald_args_diagnostics::Diagnostics,
    ) -> Result<Vec<Vec<u8>>> {
        let preserve: Vec<_> = self
            .inputs
            .iter()
            .flat_map(|(_, m)| m.symbols.iter().map(|(name, _)| name.as_ref()))
            .collect();
        let modules: Vec<_> = self.inputs.iter().map(|(bytes, _)| *bytes).collect();
        let session = self.session.as_ref().unwrap();
        let mut backend = opts.llvm_args.clone();
        if let Some(level) = opts.lto_optimization {
            backend.push(format!("-O{level}"));
        }
        let options = CompileOptions {
            threads: worker_threads(opts, pool_width),
            cache_dir: opts.lto_cache.as_deref(),
            backend: &backend,
        };
        let resolution_required =
            opts.lto_worker.required() || opts.allow_multiple_definition || opts.no_inhibit_exec;
        if self.worker.is_none() && (resolution_required || !opts.wrap.is_empty()) {
            self.worker = Some(opts.lto_worker.executable(
                self.library.as_ref().unwrap(),
                &session.version()?,
                resolution_required,
            )?);
        }
        let worker = self.worker.as_ref().and_then(|w| w.as_ref());
        self.winning_bitcode.clear();
        let output = if let Some(worker) = worker {
            // Lookup-only tables: symbol/input traversal, not hash iteration,
            // determines winners and the worker's resolution order.
            let mut selected = hashbrown::HashMap::<&[u8], (usize, bool)>::new();
            for (i, (_, metadata)) in self.inputs.iter().enumerate() {
                for (name, flags) in &metadata.symbols {
                    let kind = flags & 0x700;
                    if matches!(kind, 0x400 | 0x500) {
                        continue;
                    }
                    let weak = kind != 0x100;
                    if let Some(&(previous, was_weak)) = selected.get(name.as_ref()) {
                        ensure!(
                            weak || was_weak
                                || opts.allow_multiple_definition
                                || opts.no_inhibit_exec,
                            "duplicate LTO symbol {} in {} and {}",
                            String::from_utf8_lossy(name),
                            self.names[previous],
                            self.names[i]
                        );
                        if !weak
                            && !was_weak
                            && opts.no_inhibit_exec
                            && !opts.allow_multiple_definition
                        {
                            diagnostics.warn(format_args!(
                                "duplicate LTO symbol {} in {} and {}",
                                String::from_utf8_lossy(name),
                                self.names[previous],
                                self.names[i]
                            ));
                        }
                        if (!weak && was_weak)
                            || (!weak && opts.no_inhibit_exec && !opts.allow_multiple_definition)
                        {
                            selected.insert(name, (i, weak));
                        }
                    } else {
                        selected.insert(name, (i, weak));
                    }
                }
            }
            let mut worker_modules = Vec::new();
            for (i, (bytes, metadata)) in self.inputs.iter().enumerate() {
                use bald_llvm_lto::worker::Resolutions;
                let mut resolutions = if self.ordered_symbols && metadata.worker_symbols_ordered {
                    if self.packed_symbols {
                        Resolutions::Packed(String::with_capacity(metadata.symbols.len()))
                    } else {
                        Resolutions::Ordered(Vec::with_capacity(metadata.symbols.len()))
                    }
                } else {
                    Resolutions::Named(std::collections::BTreeMap::new())
                };
                for (name, flags) in &metadata.symbols {
                    let name = std::str::from_utf8(name)?;
                    let kind = flags & 0x700;
                    let defined = !matches!(kind, 0x400 | 0x500);
                    let mut prevailing = defined
                        && selected
                            .get(name.as_bytes())
                            .is_some_and(|&(index, _)| index == i);
                    if prevailing && let Some(native) = resolution.native.get(name) {
                        let rank = match kind {
                            0x100 => 2,
                            0x200 => 1,
                            _ => 0,
                        };
                        let duplicate = native.rank == 2 && rank == 2;
                        ensure!(
                            !duplicate || opts.allow_multiple_definition || opts.no_inhibit_exec,
                            "duplicate native/LTO symbol {name}"
                        );
                        if duplicate && opts.no_inhibit_exec && !opts.allow_multiple_definition {
                            diagnostics.warn(format_args!("duplicate native/LTO symbol {name}"));
                        }
                        let order = resolution.input_order[&self.names[i]];
                        prevailing = rank > native.rank
                            || (rank == native.rank
                                && if duplicate
                                    && opts.no_inhibit_exec
                                    && !opts.allow_multiple_definition
                                {
                                    order > native.order
                                } else {
                                    order < native.order
                                });
                        if prevailing {
                            self.winning_bitcode.insert(name.to_owned());
                        }
                    }
                    let public = !matches!(flags & 0x3800, 0x800 | 0x1000);
                    let visible = opts.relocatable
                        || opts.export_all
                        || !opts.gc
                        || resolution.visible.contains(name)
                        || ((opts.export_dynamic || (opts.pic() && kind == 0x300)) && public)
                        || opts.wrap.iter().any(|wrapped| {
                            name == wrapped
                                || name == format!("__real_{wrapped}")
                                || name == format!("__wrap_{wrapped}")
                        });
                    let bits = u8::from(prevailing)
                        | (u8::from(visible) << 1)
                        | (u8::from(prevailing && (!opts.pic() || opts.symbolic)) << 2)
                        | (u8::from(opts.wrap.contains(name)) << 3)
                        | (u8::from(opts.export_dynamic && public) << 4);
                    resolutions.insert(name, bits);
                }
                worker_modules.push(bald_llvm_lto::worker::Module {
                    identifier: &self.names[i],
                    bytes,
                    resolutions,
                });
            }
            bald_llvm_lto::worker::compile(
                worker,
                bald_llvm_lto::worker::Request {
                    options: &opts.lto_worker,
                    modules: &worker_modules,
                    skipped,
                    output: &opts.output,
                    optimize: opts.lto_optimization.unwrap_or(2),
                    threads: options.threads,
                    pic: opts.pic() || opts.relocatable,
                    cache: options.cache_dir,
                    llvm_args: &opts.llvm_args,
                    io_ranges: self.io_ranges,
                    in_process: self.metadata_reader.as_ref().filter(|_| self.in_process),
                },
            )?
        } else if !opts.wrap.is_empty() {
            session.compile_interposable(
                &modules,
                preserve,
                options,
                opts.pic() || opts.relocatable,
            )?
        } else if opts.pic() || opts.relocatable {
            // Partial objects can feed a later shared link; PIC also links statically.
            session.compile(&modules, preserve, options)?
        } else {
            session.compile_wasm(&modules, preserve, options)?
        };
        if let Some(path) = &opts.lto_object {
            for (index, bytes) in output.iter().enumerate() {
                let path = if index == 0 {
                    path.clone()
                } else {
                    let mut name = path.as_os_str().to_os_string();
                    name.push(index.to_string());
                    name.into()
                };
                std::fs::write(&path, bytes)
                    .with_context(|| format!("writing LTO object {}", path.display()))?;
            }
        }
        self.dirty = false;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lto_workers_reuse_pool_width_unless_explicitly_overridden() {
        let mut opts = crate::Options::default();
        assert_eq!(worker_threads(&opts, 4), 4);
        assert_eq!(worker_threads(&opts, 1), 1);
        opts.threads = Some(2);
        assert_eq!(worker_threads(&opts, 8), 2);
        opts.lto_threads = Some(6);
        assert_eq!(worker_threads(&opts, 8), 6);
    }

    #[test]
    fn speculative_runtime_work_is_bounded() {
        assert!(preselect_runtime(0, 64 * 1024));
        assert!(!preselect_runtime(0, 64 * 1024 + 1));
        assert!(!preselect_runtime(256 * 1024, 256 * 1024));
        assert!(preselect_runtime(1024 * 1024, 256 * 1024));
        assert!(preselect_runtime(1024 * 1024, 512 * 1024));
        assert!(!preselect_runtime(1024 * 1024, 512 * 1024 + 1));
        assert!(!preselect_runtime(usize::MAX, usize::MAX));
    }

    #[test]
    fn native_arrivals_only_reconsider_bitcode_definitions() {
        let mut lto = Lto::new();
        lto.add_metadata(
            "module",
            &[],
            bald_llvm_lto::ModuleMetadata {
                worker_symbols_ordered: false,
                triple: b"wasm32-unknown-unknown".to_vec(),
                linker_options: vec![],
                symbols: vec![
                    (b"defined".to_vec(), 0x100),
                    (b"weak_defined".to_vec(), 0x300),
                    (b"common".to_vec(), 0x200),
                    (b"reference".to_vec(), 0x400),
                    (b"weak_reference".to_vec(), 0x500),
                ],
            }
            .map_names(Cow::Owned),
            &crate::Options::default(),
        )
        .unwrap();
        for name in ["defined", "weak_defined", "common"] {
            assert!(lto.has_definition(name));
        }
        for name in ["reference", "weak_reference"] {
            assert!(lto.has_symbol(name));
            assert!(!lto.has_definition(name));
        }
        assert!(!lto.has_definition("absent"));
    }

    #[test]
    fn cached_extraction_matches_full_scan_across_rounds() {
        let mut lto = Lto::new();
        let mut names = crate::names::Names::default();
        let opts = crate::Options::default();
        let mut incremental = HashSet::new();
        let mut native_references = HashSet::new();
        let mut native_definitions = HashSet::new();
        for round in 0..40 {
            // Overlap undefined/defined names both within and across modules;
            // include weak references, weak definitions and common symbols.
            let symbols = (0..17)
                .map(|i| {
                    (
                        format!("symbol{}", (round * 7 + i * 3) % 53).into_bytes(),
                        [0x100, 0x200, 0x300, 0x400, 0x500][(round + i) % 5],
                    )
                })
                .collect();
            lto.add_metadata(
                "module",
                b"",
                bald_llvm_lto::ModuleMetadata {
                    worker_symbols_ordered: false,
                    triple: b"wasm32".to_vec(),
                    linker_options: vec![],
                    symbols,
                }
                .map_names(Cow::Owned),
                &opts,
            )
            .unwrap();
            let reference = names.intern(&format!("symbol{}", round * 11 % 60));
            native_references.insert(reference);
            incremental.insert(reference);
            if round % 5 == 0 {
                native_definitions.insert(names.intern(&format!("symbol{}", round * 3 % 60)));
            }
            lto.extend_needed(&mut names, &mut incremental, false)
                .unwrap();
            incremental.retain(|id| !native_definitions.contains(id));
            let mut rebuilt = native_references.clone();
            lto.extend_needed(&mut names, &mut rebuilt, true).unwrap();
            rebuilt.retain(|id| !native_definitions.contains(id));
            assert_eq!(incremental, rebuilt, "incremental round={round}");
            for dirty in [true, false, true] {
                // A clean compilation suppresses bitcode needs. A later
                // native extraction dirties LTO without adding a module.
                lto.dirty = dirty;
                let mut expected: HashSet<_> = (0..60)
                    .filter(|i| (i + round) % 4 == 0)
                    .map(|i| names.intern(&format!("symbol{i}")))
                    .collect();
                let mut actual = expected.clone();
                if dirty {
                    for (_, metadata) in &lto.inputs {
                        for (name, flags) in &metadata.symbols {
                            if flags & 0x700 == 0x400 {
                                expected.insert(names.intern(std::str::from_utf8(name).unwrap()));
                            }
                        }
                    }
                    for (_, metadata) in &lto.inputs {
                        for (name, flags) in &metadata.symbols {
                            if !matches!(flags & 0x700, 0x400 | 0x500) {
                                expected.remove(&names.intern(std::str::from_utf8(name).unwrap()));
                            }
                        }
                    }
                }
                lto.extend_needed(&mut names, &mut actual, true).unwrap();
                assert_eq!(actual, expected, "round={round}, dirty={dirty}");
            }
        }
    }
}
