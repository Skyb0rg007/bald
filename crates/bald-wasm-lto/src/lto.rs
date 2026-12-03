//! Keep bitcode selection lazy and reuse bald's LLVM full/ThinLTO code generator.
use anyhow::{Context, Result, ensure};
use bald_error::implementation::anyhow_context_message as context_error;
use bald_input_archive::display_name as member;
use bald_llvm_lto::Session;
use bald_llvm_wasm_metadata::wasm_metadata::Metadata;
use hashbrown::HashSet;
use std::borrow::Cow;

/// Like wasm-ld, `--trace` and `--trace-symbol` report a bitcode file when
/// it joins the link, eagerly or extracted from an archive.
fn trace(name: &str, metadata: &Metadata<'_>, opts: &crate::Options) {
    if opts.trace {
        opts.trace_line(member(name).into_owned());
    }
    if opts.trace_symbols.is_empty() {
        return;
    }
    for (symbol, flags) in &metadata.symbols {
        let symbol = String::from_utf8_lossy(symbol);
        if opts.trace_symbols.contains(symbol.as_ref()) {
            let kind = if matches!(flags & 0x700, 0x400 | 0x500) { "reference to" } else { "definition of" };
            opts.trace_line(format!("{}: {kind} {symbol}", member(name)));
        }
    }
}

fn worker_threads(opts: &crate::Options, pool_width: usize) -> usize {
    opts.lto_threads.or(opts.threads).unwrap_or(pool_width)
}

#[derive(Clone, serde::Serialize, serde::Deserialize)]
pub struct NativeDefinition {
    #[serde(default)]
    pub comdat: Option<String>,
    pub rank: u8,
    pub order: usize,
}

pub struct Resolution<'a> {
    pub native: &'a hashbrown::HashMap<String, NativeDefinition>,
    pub native_comdats: &'a hashbrown::HashMap<String, usize>,
    pub input_order: &'a hashbrown::HashMap<String, usize>,
    /// For a name defined more than once, a bitcode file taking part, the
    /// input wasm-ld meets defining it first: Some LTO input, or None for a
    /// native object. Equally weak definitions keep that one.
    pub first_met: &'a hashbrown::HashMap<String, Option<usize>>,
    /// Weak IR definitions encountered after a shared-library provider.
    pub shared_weak: &'a HashSet<String>,
    /// LTO input indices in wasm-ld parse order.
    pub module_order: &'a [usize],
    /// Joint native/bitcode parse rank for each LTO input.
    pub comdat_order: &'a [usize],
    pub visible: &'a hashbrown::HashSet<String>,
}

/// An LTO input's name and its symbols with libLTO's flags.
pub type NamedInput<'b, 'a> = (&'b str, &'b [(Cow<'a, [u8]>, u32)]);

/// libLTO and the helper processes opened beside it, all or none.
struct Opened {
    session: Session,
    metadata_reader: bald_llvm_wasm_metadata::wasm_metadata::Reader,
    compiler: bald_llvm_lto_bridge::Compiler,
}

#[derive(Default)]
pub struct Lto<'a> {
    pub rounds: Vec<crate::replay::Round>,
    opened: Option<Opened>,
    memory64: Option<bool>,
    inputs: Vec<(&'a [u8], Metadata<'a>)>,
    names: Vec<String>,
    extraction_symbols: bald_archive_extract::IdState,
    extraction_pending: HashSet<usize>,
    extraction_processed: usize,
    /// The generated code is stale: an input came or went since the last
    /// compilation, or a native object can change what bitcode resolves to.
    dirty: bool,
    pub generated: Vec<usize>,
    pub winning_bitcode: HashSet<String>,
    pub winning_comdats: HashSet<String>,
    /// The bitcode releases of the link's inputs, for choosing libLTO.
    producers: bald_llvm_lto_adapter::discovery::Producers,
    toolchain: Option<Toolchain>,
}

/// Every file discovery consulted to choose libLTO, its LLVM runtime and the
/// helper, present or not: a relink may reuse LTO's output only while each
/// is as it was.
#[derive(Clone, Debug, Default)]
pub struct Toolchain {
    pub files: Vec<std::path::PathBuf>,
}
impl<'a> Lto<'a> {
    pub fn new() -> Self {
        Self::default()
    }
    /// What chose this link's compiler, once one was opened.
    pub fn toolchain(&self) -> Option<Toolchain> {
        self.toolchain.clone()
    }
    /// The link's inputs (archives included) beyond the bitcode file that
    /// opens libLTO, which must read their newest bitcode too. Call it
    /// before the first `add` or `metadata`.
    pub fn note_inputs<'b>(&mut self, inputs: impl IntoIterator<Item = &'b [u8]>) {
        for data in inputs {
            self.producers.add(data);
        }
    }
    /// Opens libLTO for the first bitcode file, `bytes`, and the inputs noted.
    fn session(&mut self, opts: &crate::Options, bytes: &[u8]) -> Result<&Opened> {
        Session::require_support()?;
        if self.opened.is_none() {
            #[cfg(target_os = "linux")]
            {
                // Full LTO generates code on one thread unless partitioned, as a
                // single-threaded link does: both gain from eager arena commits.
                let full = opts.lto_adapter.partitions.unwrap_or(1) <= 1
                    && !bald_llvm_irsymtab::bitstream::is_thin(bytes).unwrap_or(true);
                let serial = full || opts.lto_threads.or(opts.threads) == Some(1);
                bald_loader_host::prepare_optional_handoff(serial, || {
                    // Avoid another frontend startup on tiny LTO. This runs only
                    // for actual bitcode, without retaining/allocating CLI state
                    // or adding filesystem work to native-object links.
                    opts.inputs
                        .iter()
                        .try_fold(0_u64, |total, (path, _)| {
                            std::fs::metadata(path).map(|m| total.saturating_add(m.len()))
                        })
                        .is_ok_and(|bytes| bytes >= 256 * 1024)
                });
            }
            let explicit_override =
                opts.lto_library.is_some() || opts.lto_adapter.helper.is_some() || bald_env::lto_adapter().is_some();
            ensure!(
                opts.lto_backend.is_none() || !explicit_override,
                "--lto-backend cannot be combined with --lto-library, --lto-adapter or BALD_LTO_ADAPTER"
            );
            let backend =
                bald_llvm_lto_adapter::adapter::Backend::discover(opts.lto_backend.as_deref(), explicit_override)?;
            let consulted = std::cell::RefCell::new(Vec::new());
            let consult = |path: &std::path::Path| consulted.borrow_mut().push(path.to_owned());
            if !explicit_override {
                match (&opts.lto_backend, std::env::current_exe()?.parent()) {
                    (Some(directory), _) => consult(&directory.join("backend.json")),
                    (None, Some(directory)) => consult(&directory.join("../lib/bald/wasm-lto/backend.json")),
                    (None, None) => {}
                }
            }
            let path = if let Some(backend) = &backend {
                consult(&backend.library);
                consult(&backend.helper);
                backend.library.clone()
            } else if let Some(path) = &opts.lto_library {
                consult(path);
                path.clone()
            } else {
                let library = bald_llvm_lto_adapter::discovery::find_default(
                    &bald_env::get(bald_env::Var::Path).unwrap_or_default(),
                    &["LTO.dll", "libLTO.dll", "../lib/libLTO.so", "../lib/libLTO.dylib"],
                    |path| {
                        consult(path);
                        path.is_file()
                    },
                    |clang| {
                        let resolved = clang.canonicalize().ok();
                        resolved.iter().for_each(|resolved| consult(resolved));
                        resolved
                    },
                    {
                        let mut producers = self.producers;
                        producers.add(bytes);
                        producers
                    },
                )?
                .context("LLVM bitcode requires the matching libLTO; pass --lto-library=PATH")?;
                if opts.verbose {
                    eprintln!("bald-wasm: using libLTO {}", library.path.display());
                }
                library.path
            };
            let mut args = opts.llvm_args.clone();
            if let Some(level) = opts.lto_optimization {
                args.push(format!("-O{level}"));
            }
            let session = Session::open_with_options(&path, &args)?;
            let runtime = session.runtime();
            consult(runtime.image());
            let helper = if let Some(backend) = backend {
                backend.validate(runtime)?;
                if opts.verbose {
                    eprintln!("bald-wasm: using LTO backend {}", backend.manifest.display());
                }
                backend.helper
            } else {
                let helper = bald_llvm_lto_adapter::adapter::Options {
                    build_missing: true,
                    verbose: opts.verbose,
                    ..opts.lto_adapter.clone()
                }
                .discover(&path, runtime, |probed| {
                    consult(probed);
                    Ok(())
                })?;
                consult(&helper);
                if opts.verbose {
                    eprintln!("bald-wasm: using LTO helper {}", helper.display());
                }
                helper
            };
            let metadata_reader = bald_llvm_wasm_metadata::wasm_metadata::Reader::open(&helper, runtime)?;
            let compiler = bald_llvm_lto_bridge::Compiler::open(&helper, runtime)?;
            self.opened = Some(Opened { session, metadata_reader, compiler });
            self.toolchain = Some(Toolchain { files: consulted.into_inner() });
        }
        Ok(self.opened.as_ref().expect("opened above"))
    }
    pub fn metadata(&mut self, bytes: &'a [u8], opts: &crate::Options) -> Result<Metadata<'a>> {
        let opened = self.session(opts, bytes)?;
        let version = opened.session.runtime().version().to_owned();
        let read = || -> Result<Metadata<'a>> {
            Ok(match opened.metadata_reader.read(bytes)? {
                Some(metadata) => metadata,
                None => {
                    let mut metadata: Metadata<'a> = opened.session.metadata(bytes)?.map_names(Cow::Owned);
                    let comdats: HashSet<_> = opened.metadata_reader.comdats(bytes)?.into_iter().collect();
                    for (name, flags) in &mut metadata.symbols {
                        if comdats.contains(name.as_ref()) {
                            *flags |= bald_llvm_wasm_metadata::wasm_metadata::COMDAT;
                        }
                    }
                    metadata
                }
            })
        };
        let metadata = read().map_err(|error| match bald_llvm_lto_adapter::discovery::too_new(&version, bytes) {
            Some(why) => context_error(error, why),
            None => error,
        })?;
        Self::validate_metadata(metadata)
    }
    fn validate_metadata(mut metadata: Metadata<'a>) -> Result<Metadata<'a>> {
        ensure!(
            [b"wasm32".as_slice(), b"wasm64".as_slice()]
                .iter()
                .any(|prefix| metadata.triple == *prefix || metadata.triple.starts_with(&[*prefix, b"-"].concat())),
            "LTO requires a WebAssembly target triple"
        );
        // libLTO reports internal alias targets as well as linker-visible
        // symbols. Their names are module-local and must not participate in
        // archive extraction, duplicate checks, or cross-module resolution.
        // Hidden symbols, in contrast, still have external linkage.
        metadata.symbols.retain(|(_, flags)| flags & 0x3800 != 0x800);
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
        self.add_metadata_traced(name, bytes, metadata, opts, true)
    }
    pub fn add_lazy_metadata(
        &mut self,
        name: &str,
        bytes: &'a [u8],
        metadata: Metadata<'a>,
        opts: &crate::Options,
    ) -> Result<()> {
        self.add_metadata_traced(name, bytes, metadata, opts, false)
    }
    fn add_metadata_traced(
        &mut self,
        name: &str,
        bytes: &'a [u8],
        metadata: Metadata<'a>,
        opts: &crate::Options,
        traced: bool,
    ) -> Result<()> {
        let memory64 = metadata.triple.starts_with(b"wasm64");
        ensure!(
            self.memory64.is_none_or(|width| width == memory64) && opts.memory64.is_none_or(|width| width == memory64),
            "memory width mismatch in LTO input"
        );
        self.memory64 = Some(memory64);
        if traced {
            trace(name, &metadata, opts);
        }
        self.inputs.push((bytes, metadata));
        self.names.push(name.into());
        self.dirty = true;
        Ok(())
    }
    /// Take back an input added with `add_metadata`.
    pub fn remove(&mut self, index: usize) -> Metadata<'a> {
        self.names.remove(index);
        if index < self.extraction_processed {
            self.extraction_processed -= 1;
        }
        self.dirty = true;
        self.inputs.remove(index).1
    }
    pub fn dirty(&self) -> bool {
        self.dirty
    }
    /// A native object changed what bitcode resolves to: compile again.
    pub fn invalidate(&mut self) {
        self.dirty = true;
    }
    /// Once every bitcode input is returned, nothing is left to compile and
    /// nothing is stale. Yields the generated objects to deactivate.
    pub fn retire_generated(&mut self) -> std::vec::Drain<'_, usize> {
        debug_assert_eq!(self.input_count(), 0);
        self.dirty = false;
        self.generated.drain(..)
    }
    fn compiled(&self) -> Result<&bald_llvm_lto_bridge::Compiler> {
        Ok(&self.opened.as_ref().context("LTO compiles only after libLTO reads an input")?.compiler)
    }
    pub fn has_symbol(&self, name: &str) -> bool {
        self.inputs.iter().any(|(_, m)| m.symbols.iter().any(|(n, _)| n.as_ref() == name.as_bytes()))
    }
    pub fn has_definition(&self, name: &str) -> bool {
        self.inputs.iter().any(|(_, metadata)| {
            metadata
                .symbols
                .iter()
                .any(|(symbol, flags)| symbol.as_ref() == name.as_bytes() && !matches!(flags & 0x700, 0x400 | 0x500))
        })
    }
    /// Each LTO input's symbols in libLTO's order, with their flags.
    pub fn input_symbols(&self) -> impl Iterator<Item = &[(Cow<'a, [u8]>, u32)]> {
        self.inputs.iter().map(|(_, metadata)| metadata.symbols.as_slice())
    }
    /// Each LTO input's name and symbols, in input order.
    pub fn named_inputs(&self) -> Vec<NamedInput<'_, 'a>> {
        (self.names.iter().map(String::as_str)).zip(self.inputs.iter().map(|(_, m)| m.symbols.as_slice())).collect()
    }
    pub fn raw_inputs(&self) -> impl Iterator<Item = (&str, &'a [u8])> {
        self.names.iter().zip(&self.inputs).map(|(n, (b, _))| (n.as_str(), *b))
    }
    pub fn input_count(&self) -> usize {
        self.inputs.len()
    }
    pub fn has_extraction_definition(&self, id: usize) -> bool {
        self.extraction_symbols.is_defined(id)
    }
    pub fn runtime_libcalls(&self, first_input: Option<usize>) -> Result<Vec<String>> {
        match (self.opened.as_ref(), self.inputs.first()) {
            (Some(Opened { metadata_reader: reader, .. }), Some((_, metadata))) => reader.runtime_libcalls(
                &metadata.triple,
                &first_input.map_or_else(Vec::new, |first| {
                    self.inputs[first..].iter().map(|(bytes, _)| *bytes).collect::<Vec<_>>()
                }),
            ),
            _ => Ok(Vec::new()),
        }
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
                        if self.extraction_symbols.reference(id)? && !self.extraction_symbols.is_defined(id) {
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
        let replay = opts.archive_order_reuse.as_ref().map(|_| crate::replay::Round {
            inputs: self.names.clone(),
            native_comdats: resolution.native_comdats.iter().map(|(n, &v)| (n.clone(), v)).collect(),
            native: resolution.native.iter().map(|(n, v)| (n.clone(), v.clone())).collect(),
            input_order: resolution.input_order.iter().map(|(n, v)| (n.clone(), *v)).collect(),
            first_met: resolution.first_met.iter().map(|(n, v)| (n.clone(), *v)).collect(),
            shared_weak: resolution.shared_weak.iter().cloned().collect(),
            module_order: resolution.module_order.to_vec(),
            comdat_order: resolution.comdat_order.to_vec(),
            visible: resolution.visible.iter().cloned().collect(),
            skipped: skipped.to_vec(),
            generated: Vec::new(),
        });
        let module_order: Vec<_> = if resolution.module_order.is_empty() {
            (0..self.inputs.len()).collect()
        } else {
            resolution.module_order.to_vec()
        };
        ensure!(module_order.len() == self.inputs.len(), "incomplete LTO parse order");
        let mut module_positions = vec![usize::MAX; self.inputs.len()];
        for (position, &input) in module_order.iter().enumerate() {
            ensure!(input < self.inputs.len() && module_positions[input] == usize::MAX, "invalid LTO parse order");
            module_positions[input] = position;
        }
        self.winning_bitcode.clear();
        let groups = if self.inputs.iter().any(|(_, metadata)| {
            metadata.symbols.iter().any(|(_, flags)| flags & bald_llvm_wasm_metadata::wasm_metadata::COMDAT != 0)
        }) {
            crate::comdat::select(
                self.compiled()?,
                &self
                    .names
                    .iter()
                    .zip(&self.inputs)
                    .map(|(name, (bytes, _))| (name.as_str(), *bytes))
                    .collect::<Vec<_>>(),
                &resolution,
            )?
        } else {
            crate::comdat::Selection::empty(self.inputs.len())
        };
        self.winning_comdats = groups.won.clone();
        let compiler_names: Vec<_> = self
            .names
            .iter()
            .map(|name| bald_input_archive::lto::encoded_name(name, bald_input_archive::lto::Port::Elf))
            .collect();
        let saved_output = opts
            .saved_lto
            .as_ref()
            .map(|saved| {
                let names: Vec<_> = module_order.iter().map(|&i| compiler_names[i].clone()).collect();
                saved.begin(&names)
            })
            .transpose()?;
        let skipped_names: Vec<_> = skipped
            .iter()
            .map(|name| bald_input_archive::lto::encoded_name(name, bald_input_archive::lto::Port::Elf).into_owned())
            .collect();
        let mut adapter = opts.lto_adapter.clone();
        bald_wasm_options::thin_outputs::check_thin_outputs(opts, &compiler_names, &skipped_names)?;
        adapter.stage_wasm_temps = opts.saved_lto.is_some();
        adapter.preserve_relocation_model = opts.relocatable();
        adapter
            .discarded_comdats
            .extend(groups.discarded.iter().map(|(input, name)| (module_positions[*input], name.clone())));
        let output = {
            // Lookup-only tables: symbol/input traversal, not hash iteration,
            // determines winners and the worker's resolution order.
            let mut selected = hashbrown::HashMap::<&[u8], (usize, bool)>::new();
            for &i in &module_order {
                let (_, metadata) = &self.inputs[i];
                for (name, flags) in &metadata.symbols {
                    let kind = flags & 0x700;
                    if matches!(kind, 0x400 | 0x500) || groups.lost(i, name) {
                        continue;
                    }
                    let weak = kind != 0x100;
                    // As in wasm-ld, the weak definition met first wins.
                    let met = |input| {
                        kind == 0x300
                            && std::str::from_utf8(name)
                                .is_ok_and(|name| resolution.first_met.get(name) == Some(&Some(input)))
                    };
                    if let Some(&(previous, was_weak)) = selected.get(name.as_ref()) {
                        ensure!(
                            weak || was_weak || opts.allow_multiple_definition || opts.no_inhibit_exec,
                            "duplicate LTO symbol {} in {} and {}",
                            bald_args_diagnostics::symbol_name(name, opts.demangle, true),
                            member(&self.names[previous]),
                            member(&self.names[i])
                        );
                        if !weak && !was_weak && opts.no_inhibit_exec && !opts.allow_multiple_definition {
                            diagnostics.warn(format_args!(
                                "duplicate LTO symbol {} in {} and {}",
                                bald_args_diagnostics::symbol_name(name, opts.demangle, true),
                                member(&self.names[previous]),
                                member(&self.names[i])
                            ));
                        }
                        if (!weak && was_weak)
                            || (!weak && opts.no_inhibit_exec && !opts.allow_multiple_definition)
                            || (was_weak && met(i))
                        {
                            selected.insert(name, (i, weak));
                        }
                    } else {
                        selected.insert(name, (i, weak));
                    }
                }
            }
            let mut worker_modules = Vec::with_capacity(self.inputs.len());
            for &i in &module_order {
                let (bytes, metadata) = &self.inputs[i];
                use bald_llvm_lto_types::Resolutions;
                let mut resolutions = if metadata.adapter_symbols_ordered && groups.discarded.is_empty() {
                    Resolutions::Ordered(Vec::with_capacity(metadata.symbols.len()))
                } else {
                    Resolutions::Named(std::collections::BTreeMap::new())
                };
                for (name, flags) in &metadata.symbols {
                    let name = std::str::from_utf8(name)?;
                    let kind = flags & 0x700;
                    let defined = !matches!(kind, 0x400 | 0x500);
                    let mut prevailing = defined
                        && selected.get(name.as_bytes()).is_some_and(|&(index, _)| index == i)
                        && !(kind == 0x300 && resolution.shared_weak.contains(name));
                    let coalesced = groups.symbols[i].get(name.as_bytes()).is_some_and(|group| {
                        resolution
                            .native
                            .get(name)
                            .and_then(|native| native.comdat.as_deref())
                            .is_some_and(|native| native.as_bytes() == group)
                    });
                    if prevailing && coalesced {
                        self.winning_bitcode.insert(name.to_owned());
                    }
                    if prevailing
                        && !coalesced
                        && let Some(native) = resolution.native.get(name)
                    {
                        let rank = match kind {
                            0x100 => 2,
                            0x200 => 1,
                            _ => 0,
                        };
                        let duplicate = native.rank == 2 && rank == 2;
                        let shown = || bald_args_diagnostics::symbol_name(name.as_bytes(), opts.demangle, true);
                        ensure!(
                            !duplicate || opts.allow_multiple_definition || opts.no_inhibit_exec,
                            "duplicate native/LTO symbol {}",
                            shown()
                        );
                        if duplicate && opts.no_inhibit_exec && !opts.allow_multiple_definition {
                            diagnostics.warn(format_args!("duplicate native/LTO symbol {}", shown()));
                        }
                        let order = resolution.input_order[&self.names[i]];
                        let met = (resolution.first_met.get(name)).filter(|_| rank == 0);
                        prevailing = rank > native.rank
                            || (rank == native.rank
                                && match met {
                                    // As in wasm-ld, the weak definition met
                                    // first wins.
                                    Some(&met) => met == Some(i),
                                    None if duplicate && opts.no_inhibit_exec && !opts.allow_multiple_definition => {
                                        order > native.order
                                    }
                                    None => order < native.order,
                                });
                        if prevailing {
                            self.winning_bitcode.insert(name.to_owned());
                        }
                    }
                    let public = !matches!(flags & 0x3800, 0x800 | 0x1000);
                    let visible = opts.relocatable()
                        || opts.export_all
                        || resolution.visible.contains(name)
                        // An IR declaration is not a regular-object reference.
                        // Export policy belongs to definitions, whose hidden
                        // visibility must survive public IR declarations.
                        || (defined && (opts.export_dynamic || (opts.shared() && kind == 0x300)) && public)
                        || opts.wrap.iter().any(|wrapped| {
                            name == wrapped
                                || name == format!("__real_{wrapped}")
                                || name == format!("__wrap_{wrapped}")
                        });
                    let bits = u8::from(prevailing)
                        | (u8::from(visible) << 1)
                        | (u8::from(prevailing && (!opts.pic() || opts.symbolic)) << 2)
                        | (u8::from(opts.wrap.contains(name)) << 3)
                        | (u8::from(defined && opts.export_dynamic && public) << 4);
                    resolutions.insert(name, bits);
                }
                worker_modules.push(bald_llvm_lto_types::Module { identifier: &compiler_names[i], bytes, resolutions });
            }
            bald_llvm_lto_adapter::adapter::compile(
                self.compiled()?,
                bald_llvm_lto_adapter::adapter::Request {
                    options: &adapter,
                    modules: &worker_modules,
                    skipped: &skipped_names,
                    output: saved_output.as_deref().unwrap_or(&opts.output),
                    optimize: opts.lto_optimization.unwrap_or(2),
                    threads: worker_threads(opts, pool_width),
                    // Like wasm-ld, --unresolved-symbols=import-dynamic
                    // compiles PIC too, so code reaches imports through the
                    // GOT.
                    pic: opts.pic() || opts.import_dynamic(),
                    cache: opts.lto_cache.as_deref(),
                    llvm_args: &opts.llvm_args,
                },
            )?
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
                opts.write_report(&path, bytes).with_context(|| format!("writing LTO object {}", path.display()))?;
            }
        }
        if let Some(mut replay) = replay {
            replay.generated = output.clone();
            self.rounds.push(replay);
        }
        self.dirty = false;
        Ok(output)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lto_adapters_reuse_pool_width_unless_explicitly_overridden() {
        let mut opts = crate::Options::default();
        assert_eq!(worker_threads(&opts, 4), 4);
        assert_eq!(worker_threads(&opts, 1), 1);
        opts.threads = Some(2);
        assert_eq!(worker_threads(&opts, 8), 2);
        opts.lto_threads = Some(6);
        assert_eq!(worker_threads(&opts, 8), 6);
    }

    #[test]
    fn native_arrivals_only_reconsider_bitcode_definitions() {
        let mut lto = Lto::new();
        lto.add_metadata(
            "module",
            &[],
            bald_llvm_lto_types::ModuleMetadata {
                adapter_symbols_ordered: false,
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
                bald_llvm_lto_types::ModuleMetadata {
                    adapter_symbols_ordered: false,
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
            lto.extend_needed(&mut names, &mut incremental, false).unwrap();
            incremental.retain(|id| !native_definitions.contains(id));
            let mut rebuilt = native_references.clone();
            lto.extend_needed(&mut names, &mut rebuilt, true).unwrap();
            rebuilt.retain(|id| !native_definitions.contains(id));
            assert_eq!(incremental, rebuilt, "incremental round={round}");
            for dirty in [true, false, true] {
                // A clean compilation suppresses bitcode needs. A later
                // native extraction dirties LTO without adding a module.
                lto.dirty = dirty;
                let mut expected: HashSet<_> =
                    (0..60).filter(|i| (i + round) % 4 == 0).map(|i| names.intern(&format!("symbol{i}"))).collect();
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
