//! Resolve bitcode through ordinary COFF archive extraction, then replace the
//! symbol-only views with objects from the shared LLVM code generator.
use super::{Arc, Context, InputContext, ParsedCoff, Result, coff, mmap_input};
use anyhow::{bail, ensure};
use bald_coff_types::{IMAGE_SYM_CLASS_EXTERNAL, IMAGE_SYM_CLASS_WEAK_EXTERNAL};
use bald_error::implementation::anyhow_context_message as context_error;
use bald_llvm_lto::Session;
use bald_llvm_lto::is_bitcode;
use bald_llvm_lto_types::ModuleMetadata;
use bald_pe_command_symbols::lto::Wrap;
use bald_pe_command_symbols::summary::object as summary_object;
use rustc_hash::FxHashMap;
use std::path::{Path, PathBuf};
type Key = (usize, usize);
struct Input<'a> {
    bitcode: bald_llvm_lto::native::NativeInput<'a>,
    name: String,
    summary: &'a [u8],
    empty: &'a [u8],
    machine: u16,
    compiled: bool,
}
pub struct Lto<'ctx, 'link> {
    context: &'ctx InputContext<'link>,
    backend: Vec<String>,
    library: Option<PathBuf>,
    cache: Option<PathBuf>,
    tuning: bald_llvm_lto_types::Tuning,
    worker: Option<PathBuf>,
    generated_data: rustc_hash::FxHashSet<usize>,
    locally_imported_definitions: rustc_hash::FxHashSet<Vec<u8>>,
    visible: std::collections::BTreeSet<String>,
    optional: crate::optional::Includes,
    comdats: bald_pe_lto_selection::Selection,
    session: Option<Session>,
    inputs: FxHashMap<Key, Input<'link>>,
    summaries: FxHashMap<usize, Key>,
    selected: Vec<Key>,
    /// Native inputs whose definitions participated in the last codegen.
    selected_native: Vec<usize>,
    /// First selection order survives archive restarts after code generation.
    input_positions: FxHashMap<usize, usize>,
    thin_datas: FxHashMap<PathBuf, &'link [u8]>,
    /// The link's inputs, whose bitcode decides which libLTO bald picks.
    link_inputs: Vec<&'link [u8]>,
    wrap: Wrap,
    /// `/lldemit:llvm` or `/lldemit:asm`: the image's path, and once LTO
    /// has run, the files it emitted instead (see `crate::emit`).
    output: PathBuf,
    emitted: Option<bald_pe_lto_support::emit::Files>,
}
impl<'ctx, 'link> Lto<'ctx, 'link> {
    pub fn gnu_ld(&self) -> bool {
        self.comdats.gnu_ld
    }
    pub fn is_generated(&self, data: &[u8]) -> bool {
        self.generated_data.contains(&(data.as_ptr() as usize))
    }
    pub fn locally_imported_definitions(&self) -> impl Iterator<Item = &[u8]> {
        self.locally_imported_definitions.iter().map(Vec::as_slice)
    }
    pub fn wrapped_aliases(&self) -> Option<bald_pe_command_symbols::lto::GeneratedAliases<'_>> {
        (!self.wrap.visible.is_empty()).then_some(bald_pe_command_symbols::lto::GeneratedAliases {
            generated: &self.generated_data,
            definitions: &self.wrap.strong,
        })
    }
    pub fn is_summary(&self, data: &[u8]) -> bool {
        self.summaries.contains_key(&(data.as_ptr() as usize))
    }
    pub fn directive_view(&self, data: &[u8]) -> Option<&'link [u8]> {
        self.summaries.get(&(data.as_ptr() as usize)).map(|key| self.inputs[key].empty)
    }
    /// NOREF retains original undefineds that resolved to selected imports,
    /// even when codegen eliminated their last caller.
    pub fn directive_view_with_imports(
        &self,
        data: &[u8],
        imports: &rustc_hash::FxHashSet<&[u8]>,
        aliases: &FxHashMap<Vec<u8>, Vec<u8>>,
    ) -> Result<Option<&'link [u8]>> {
        let Some(key) = self.summaries.get(&(data.as_ptr() as usize)) else { return Ok(None) };
        let input = &self.inputs[key];
        if imports.is_empty() {
            return Ok(Some(input.empty));
        }
        let object =
            coff::CoffObject::parse(input.name.clone(), input.summary).map_err(bald_error_core::Error::into_anyhow)?;
        let symbols: Vec<_> = object
            .symbols
            .iter()
            .filter(|symbol| symbol.section_number == 0 && symbol.value == 0)
            .map(|symbol| object.symbol_name(symbol))
            .filter(|&name| {
                let mut current = name;
                for _ in 0..=aliases.len() {
                    if imports.contains(current)
                        || current.strip_prefix(b"__imp_").is_some_and(|base| imports.contains(base))
                    {
                        return true;
                    }
                    let Some(next) = aliases.get(current) else { return false };
                    current = next;
                }
                false
            })
            .map(|name| (name, 0, 0))
            .collect();
        if symbols.is_empty() {
            return Ok(Some(input.empty));
        }
        let directives = object.sections.iter().enumerate().find_map(|(index, section)| {
            (object.section_name_at(index) == b".drectve").then(|| object.section_data(section))
        });
        let bytes = summary_object(input.machine, directives.unwrap_or_default(), &symbols)?;
        Ok(Some(self.context.storage().retain(bytes).as_slice()))
    }
    #[inline]
    pub fn has_ir(&self) -> bool {
        self.session.is_some()
    }
    /// Runtime definitions stay lazy unless this link has selected IR.
    pub fn runtime_symbols(&mut self, objects: &[ParsedCoff<'_>]) -> Result<Option<rustc_hash::FxHashSet<Vec<u8>>>> {
        if self.comdats.gnu_ld {
            return Ok(None);
        }
        let Some(session) = &self.session else {
            return Ok(None);
        };
        let selected: Vec<_> = objects
            .iter()
            .filter_map(|object| {
                self.summaries.get(&(object.data.as_ptr() as usize)).and_then(|key| self.inputs.get(key))
            })
            .collect();
        if selected.is_empty() {
            return Ok(None);
        }
        let compiler = session.runtime_libcalls()?;
        let mut triples = rustc_hash::FxHashSet::default();
        let mut symbols = rustc_hash::FxHashSet::default();
        for input in selected {
            let metadata = input.bitcode.metadata(session)?;
            if !triples.insert(metadata.triple.clone()) {
                continue;
            }
            let names = bald_lto_runtime_symbols::runtime_names(&metadata.triple, compiler.clone());
            symbols.extend(names.into_iter().map(|name| {
                if let Some(escaped) = name.strip_prefix(b"\x01") {
                    escaped.to_vec()
                } else if input.machine == bald_coff_types::IMAGE_FILE_MACHINE_I386 {
                    [b"_".as_slice(), name.as_slice()].concat()
                } else {
                    name
                }
            }));
        }
        self.visible.extend(
            symbols
                .iter()
                .map(|name| std::str::from_utf8(name).map(str::to_owned))
                .collect::<std::result::Result<Vec<_>, _>>()?,
        );
        Ok(Some(symbols))
    }
    pub fn take_comdats(&mut self) -> bald_pe_lto_selection::Selection {
        std::mem::take(&mut self.comdats)
    }
    /// Where `/lldemit` writes, the image's path.
    pub fn with_output(mut self, output: &Path) -> Self {
        output.clone_into(&mut self.output);
        if let Some(temps) = &mut self.tuning.save_temps {
            output.clone_into(&mut temps.output);
        }
        self
    }
    /// What `/lldemit:llvm` or `/lldemit:asm` emitted, to write instead of
    /// linking an image.
    pub fn take_emitted(&mut self) -> Option<bald_pe_lto_support::emit::Files> {
        if bald_pe_lto_support::index_only(&self.tuning) && self.emitted.is_none() {
            return Some(Vec::new());
        }
        self.emitted.take()
    }
    pub fn into_thin_paths(self) -> Vec<PathBuf> {
        self.thin_datas.into_keys().collect()
    }
    pub fn new(
        context: &'ctx InputContext<'link>,
        library: Option<PathBuf>,
        (cache, mut tuning): (Option<PathBuf>, bald_llvm_lto_types::Tuning),
        backend: &[String],
        worker: Option<PathBuf>,
        (mingw, force_multiple, duplicate_weak, msvc_weak): (bool, bool, bool, bool),
    ) -> Self {
        // A PE link keeps a relink cache only under /INCREMENTAL. One naming
        // no ThinLTO cache keeps that beside it, as other formats do.
        let wants =
            cache.is_none() && !bald_pe_lto_support::index_only(&tuning) && !tuning.emit_llvm && !tuning.emit_asm;
        let chosen = bald_lto_cache_dir::beside(wants, context.cache_read().cache_path());
        if chosen.is_some() && tuning.cache_policy.is_none() {
            tuning.cache_policy = Some(bald_lto_cache_dir::POLICY.to_owned());
        }
        let cache = cache.or(chosen);
        Self {
            context,
            library,
            backend: backend.iter().chain(&tuning.backend).cloned().collect(),
            cache,
            tuning,
            worker,
            generated_data: Default::default(),
            locally_imported_definitions: Default::default(),
            visible: Default::default(),
            optional: Default::default(),
            comdats: bald_pe_lto_selection::Selection {
                mingw,
                force_multiple,
                duplicate_weak,
                weak: bald_pe_lto_selection::weak::Selection::msvc(msvc_weak),
                ..Default::default()
            },
            session: None,
            inputs: FxHashMap::default(),
            summaries: FxHashMap::default(),
            selected: Vec::new(),
            selected_native: Vec::new(),
            input_positions: Default::default(),
            thin_datas: FxHashMap::default(),
            link_inputs: Vec::new(),
            wrap: Wrap::default(),
            output: PathBuf::new(),
            emitted: None,
        }
    }
    /// Set the COMDAT policy before consuming native and IR definitions.
    pub fn with_gnu_comdats(mut self, gnu: bool) -> Self {
        self.comdats.gnu_ld = gnu;
        self
    }
    /// The link's `--wrap` names; `i386` decorates them.
    pub fn with_wrap(mut self, wrap: &[String], i386: bool) -> Self {
        self.wrap = Wrap::new(wrap, i386, self.comdats.gnu_ld);
        self
    }
    /// Inputs, archives included, select libLTO when none was named.
    pub fn with_inputs(mut self, inputs: &[&'link [u8]]) -> Self {
        if self.library.is_none() {
            self.link_inputs = inputs.to_vec();
        }
        self
    }
    /// The link's inputs, for reads made outside this state (in parallel).
    pub fn input_context(&self) -> &'ctx InputContext<'link> {
        self.context
    }
    /// A thin member read ahead of its turn (`mmap_input`): its later
    /// [`Self::load_thin`] returns these bytes without reading it again.
    pub fn adopt_thin(&mut self, path: PathBuf, bytes: &'link [u8]) {
        self.thin_datas.entry(path).or_insert(bytes);
    }
    pub fn load_thin(&mut self, path: &Path) -> Result<&'link [u8]> {
        if let Some(&bytes) = self.thin_datas.get(path) {
            return Ok(bytes);
        }
        let bytes = mmap_input(self.context, path)?;
        self.thin_datas.insert(path.to_owned(), bytes);
        Ok(bytes)
    }
    fn find_library(&self, producers: bald_llvm_lto_adapter::discovery::Producers) -> Result<PathBuf> {
        let found = bald_llvm_lto_adapter::discovery::find_default(
            &bald_env::get(bald_env::Var::Path).unwrap_or_default(),
            &["LTO.dll", "libLTO.dll", "../lib/libLTO.dylib", "../lib/libLTO.so", "libLTO.so"],
            |path| bald_input_probe::is_file(self.context.cache_recorder(), path),
            |clang| {
                if bald_input_probe::is_file(self.context.cache_recorder(), clang) {
                    clang.canonicalize().ok()
                } else {
                    None
                }
            },
            producers,
        )?
        .context("libLTO was not found on PATH")?;
        if let Some(clang) = found.clang {
            mmap_input(self.context, &clang)?;
        }
        if self.context.verbose() {
            eprintln!("bald: using libLTO {}", found.path.display());
        }
        Ok(found.path)
    }
    /// Opens libLTO for the first bitcode file, `bytes` (perhaps a thin
    /// archive member), and the rest of the link's inputs.
    fn session(&mut self, bytes: &[u8]) -> Result<&Session> {
        Session::require_support()?;
        if self.session.is_none() {
            let library = if let Some(path) = &self.library {
                path.clone()
            } else {
                let mut producers = bald_llvm_lto_adapter::discovery::Producers::of(self.link_inputs.iter().copied());
                producers.add(bytes);
                self.find_library(producers)
                    .context("LLVM bitcode requires libLTO; pass --lto-library with the compiler's LTO library")?
            };
            // Profile inputs affect code and recorded cache dependencies.
            bald_pe_lto_support::profiles(self.context, &mut self.tuning)?;
            // The compiler library affects generated code and is a real cache dependency.
            mmap_input(self.context, &library)?;
            let session = Session::open_with_options(&library, &self.backend)?;
            mmap_input(self.context, session.runtime().image())?;
            self.session = Some(session);
        }
        Ok(self.session.as_ref().unwrap())
    }
    /// Distributed COFF ThinLTO keys use archive + member basename + decimal header offset.
    /// Keep that compiler identity separate from stable diagnostic/cache names.
    pub fn parse_archive(
        &mut self,
        name: String,
        bytes: &'link [u8],
        archive: &Path,
        archive_data: &[u8],
        offset: u64,
    ) -> Result<ParsedCoff<'link>> {
        let identifier = if is_bitcode(bytes) && bald_pe_lto_support::index_only(&self.tuning) {
            let member = bald_coff_archive::stored_member_name(archive_data, offset)?;
            let member = std::str::from_utf8(member).context("ThinLTO archive member name is not UTF-8")?;
            let mut member = member.rsplit(['/', '\\']).next().unwrap_or(member).to_owned();
            if let Some(replacement) = self.tuning.thin_lto.as_ref().and_then(|thin| thin.suffix_replace.as_deref()) {
                let (old, new) = replacement.split_once(';').context("invalid ThinLTO suffix replacement")?;
                if let Some(stem) = member.strip_suffix(old) {
                    member = format!("{stem}{new}");
                }
            }
            Some(format!("{}{member}{offset}", archive.display()))
        } else {
            None
        };
        self.parse_identifier(name, bytes, identifier)
    }
    pub fn parse(&mut self, name: String, bytes: &'link [u8]) -> Result<ParsedCoff<'link>> {
        self.parse_identifier(name, bytes, None)
    }
    fn parse_identifier(
        &mut self,
        name: String,
        bytes: &'link [u8],
        identifier: Option<String>,
    ) -> Result<ParsedCoff<'link>> {
        if !is_bitcode(bytes) {
            return coff::CoffObject::parse(name, bytes)
                .map(|mut object| {
                    if self.comdats.gnu_ld && !bald_coff_types::SyntheticObject::from_options(&object.name) {
                        object.retain_gnu_directives();
                    }
                    Arc::new(object)
                })
                .map_err(bald_error_core::Error::into_anyhow);
        }
        let key = (bytes.as_ptr() as usize, bytes.len());
        if !self.inputs.contains_key(&key) {
            let bitcode = bald_llvm_lto::native::NativeInput::named(bytes, name.clone()).with_identifier(identifier);
            let session = self.session(bytes)?;
            let metadata = bitcode.metadata(session).map_err(|error| {
                let version = session.runtime().version();
                context_error(
                    match bald_llvm_lto_adapter::discovery::too_new(version, bytes) {
                        Some(why) => context_error(error, why),
                        None => error,
                    },
                    format!("{name}: reading LLVM bitcode"),
                )
            })?;
            let triple = std::str::from_utf8(&metadata.triple)?;
            ensure!(
                triple.split('-').any(|part| part == "windows" || part == "win32"),
                "{name}: LLVM target `{triple}` is not PE/COFF"
            );
            let machine = match triple.split('-').next() {
                Some("x86_64") => bald_coff_types::IMAGE_FILE_MACHINE_AMD64,
                Some("aarch64" | "arm64") => bald_coff_types::IMAGE_FILE_MACHINE_ARM64,
                Some("i386" | "i486" | "i586" | "i686") => bald_coff_types::IMAGE_FILE_MACHINE_I386,
                _ => bail!("{name}: unsupported PE LLVM target `{triple}`"),
            };
            let linker_options = bitcode.linker_options(session)?;
            let mut summary = if !self.comdats.gnu_ld {
                match bald_pe_lto_support::symbols::ordered(bytes) {
                    Some(symbols) => summary_object(machine, linker_options, &symbols)?,
                    None => summary_with_options(machine, metadata, linker_options, true)?,
                }
            } else {
                summary_with_options(machine, metadata, linker_options, false)?
            };
            if let Some(renamed) = bald_pe_command_symbols::rewrite(&summary, &self.wrap.renames) {
                summary = renamed;
            }
            let summary = self.context.storage().retain(summary).as_slice();
            // Retain directives even after compilation so default-library and
            // weak-alias discovery see the same input contracts on every pass.
            let empty = summary_object(machine, linker_options, &[])?;
            let empty = self.context.storage().retain(empty).as_slice();
            self.summaries.insert(summary.as_ptr() as usize, key);
            self.summaries.insert(empty.as_ptr() as usize, key);
            self.inputs.insert(key, Input { bitcode, name: name.clone(), summary, empty, machine, compiled: false });
        }
        let input = &self.inputs[&key];
        let data = if input.compiled && self.comdats.gnu_ld { input.empty } else { input.summary };
        coff::CoffObject::parse(name, data)
            .map(|mut object| {
                if self.comdats.gnu_ld {
                    object.retain_gnu_directives();
                }
                Arc::new(object)
            })
            .map_err(bald_error_core::Error::into_anyhow)
    }
    /// Code generation may introduce runtime calls. The caller reruns normal
    /// extraction with this object, discovering any newly needed libraries or
    /// bitcode members before the final link.
    pub fn compile(
        &mut self,
        objects: &[ParsedCoff<'link>],
        roots: crate::roots::Roots<'_>,
        unresolved: (&[bald_coff_archive::ShortImport], bool),
    ) -> Result<Option<Vec<&'link [u8]>>> {
        if self.session.is_none() {
            return Ok(None);
        }
        let mut added = false;
        let mut seen = rustc_hash::FxHashSet::default();
        for object in objects {
            let Some(key) = self.summaries.get(&(object.data.as_ptr() as usize)) else {
                continue;
            };
            let input = self.inputs.get_mut(key).unwrap();
            if !seen.insert(*key) {
                continue;
            }
            if !input.compiled {
                input.compiled = true;
                self.selected.push(*key);
                added = true;
            }
        }
        let native_objects: Vec<_> = objects
            .iter()
            .filter(|object| {
                let address = object.data.as_ptr() as usize;
                !self.summaries.contains_key(&address)
                    && !self.generated_data.contains(&address)
                    && object.symbols.iter().any(|symbol| {
                        (symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                            && (symbol.section_number != 0 || symbol.value != 0))
                            || symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    })
            })
            .map(|o| o.as_ref())
            .collect();
        let native_ids = native_objects.iter().map(|object| object.data.as_ptr() as usize).collect::<Vec<_>>();
        if !added && (self.selected.is_empty() || self.selected_native == native_ids) {
            return Ok(None);
        }
        self.selected_native = native_ids;
        if roots.filter.lld && !unresolved.1 {
            let mut weak_undefined = rustc_hash::FxHashSet::default();
            for key in &self.selected {
                weak_undefined.extend(
                    self.inputs[key]
                        .bitcode
                        .metadata(self.session.as_ref().unwrap())?
                        .symbols
                        .iter()
                        .filter_map(|(name, flags)| (flags & 0x700 == 0x500).then_some(name.as_slice())),
                );
            }
            bald_pe_lto_policy::undefined_with_weak(
                &objects.iter().map(Arc::as_ref).collect::<Vec<_>>(),
                &self.summaries.keys().copied().collect(),
                unresolved.0,
                &weak_undefined,
            )?;
        }
        self.visible.extend(roots.collect(objects)?);
        self.visible.extend(self.wrap.visible.iter().cloned());
        // Native and IR dllimport references name __imp_X. Preserve the IR
        // definition X before optimization, whichever input holds the caller.
        let ir_definitions: rustc_hash::FxHashSet<&[u8]> = objects
            .iter()
            .filter(|object| self.summaries.contains_key(&(object.data.as_ptr() as usize)))
            .flat_map(|object| {
                object.symbols.iter().filter_map(move |symbol| {
                    (symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != 0 || symbol.value != 0))
                        .then_some(object.symbol_name(symbol))
                })
            })
            .collect();
        self.optional.activate(roots.optional, &ir_definitions, &mut self.visible)?;
        for object in objects {
            for symbol in &object.symbols {
                if symbol.section_number == 0
                    && symbol.value == 0
                    && let Some(name) = object.symbol_name(symbol).strip_prefix(b"__imp_")
                    && ir_definitions.contains(name)
                {
                    self.visible.insert(std::str::from_utf8(name)?.to_owned());
                    // Codegen may erase the import after resolving it locally.
                    if roots.filter.lld && (roots.auto_export || roots.export_all) {
                        self.locally_imported_definitions.insert(name.to_vec());
                    }
                }
            }
        }
        for object in objects {
            let address = object.data.as_ptr() as usize;
            if self.summaries.contains_key(&address) {
                continue;
            }
            let generated = self.generated_data.contains(&address);
            for symbol in &object.symbols {
                if matches!(symbol.storage_class, IMAGE_SYM_CLASS_EXTERNAL | IMAGE_SYM_CLASS_WEAK_EXTERNAL)
                    && (!generated || symbol.section_number == 0)
                {
                    self.visible.insert(std::str::from_utf8(object.symbol_name(symbol))?.to_owned());
                }
            }
        }
        if roots.export_all
            || (roots.auto_export
                && roots.exports.is_empty()
                && objects.iter().all(|object| {
                    object.directive_values(bald_coff_directive_option::DirectiveOption::Export).next().is_none()
                }))
        {
            // GNU auto-export sees codegen definitions as regular objects;
            // --exclude-libs/--exclude-modules-for-implib cannot hide them.
            let filter = bald_pe_auto_export::filter::AutoExportFilter {
                lld: roots.filter.lld,
                symbols: roots.filter.symbols,
                excluded_bytes: roots.filter.excluded_bytes,
                version_script: roots.filter.version_script,
                i386: roots.filter.i386,
                no_default_excludes: roots.filter.no_default_excludes,
                ..Default::default()
            };
            for key in &self.selected {
                let input = &self.inputs[key];
                for (name, flags) in &input.bitcode.metadata(self.session.as_ref().unwrap())?.symbols {
                    if !matches!(flags & 0x700, 0x400 | 0x500)
                        && flags & 0x3800 != 0x800
                        && filter.allows(&input.name, name)
                    {
                        self.visible.insert(std::str::from_utf8(name)?.to_owned());
                    }
                }
            }
        }
        self.comdats.native.clear();
        self.comdats.duplicates.clear();
        let machine = self.inputs[&self.selected[0]].machine;
        ensure!(objects.iter().all(|o| o.header.machine == machine), "incompatible machine types in PE LTO link");
        let modules: Vec<_> = self.selected.iter().map(|key| &self.inputs[key].bitcode).collect();
        let session = self.session.as_ref().unwrap();
        if !self.wrap.visible.is_empty() {
            for module in &modules {
                self.wrap.strong.note(&self.wrap.visible, &module.metadata(session)?.symbols);
            }
        }
        let options = bald_llvm_lto_types::CompileOptions {
            threads: self.tuning.threads(rayon::current_num_threads()),
            cache_dir: self.cache.as_deref(),
            backend: &self.backend,
            tuning: Some(&self.tuning),
        };
        let mut adapter = bald_pe_lto_support::adapter(&self.tuning, self.comdats.force_multiple);
        if self.comdats.force_multiple {
            let mut modules = FxHashMap::default();
            for (module, key) in self.selected.iter().enumerate() {
                let input = &self.inputs[key];
                let strong = input
                    .bitcode
                    .metadata(session)?
                    .symbols
                    .iter()
                    .filter_map(|(name, flags)| {
                        (flags & 0x700 == 0x100 || flags & 0x700 == 0x300 && flags & 0x4000 != 0)
                            .then_some(name.clone())
                    })
                    .collect();
                modules.insert(input.summary.as_ptr() as usize, (module, strong));
            }
            self.comdats.strong =
                bald_pe_lto_policy::select(&objects.iter().map(Arc::as_ref).collect::<Vec<_>>(), &modules)?;
            adapter.discarded_comdats.clone_from(&self.comdats.strong.rejected);
        }
        let mut compilation = session.native_link(&modules, options).with_adapter_options(adapter);
        let worker = compilation.adapter(self.worker.as_deref(), true, self.context.verbose(), |path| {
            bald_input_probe::record_file_probe(self.context, path)
        })?;
        for object in objects {
            let address = object.data.as_ptr() as usize;
            if self.generated_data.contains(&address) {
                continue;
            }
            let address =
                self.summaries.get(&address).map_or(address, |key| self.inputs[key].summary.as_ptr() as usize);
            let next = self.input_positions.len();
            self.input_positions.entry(address).or_insert(next);
        }
        let native_positions: Vec<_> =
            native_objects.iter().map(|object| self.input_positions[&(object.data.as_ptr() as usize)]).collect();
        let module_positions: Vec<_> = self
            .selected
            .iter()
            .map(|key| self.input_positions[&(self.inputs[key].summary.as_ptr() as usize)])
            .collect();
        let mut generated = {
            let mut native = std::collections::BTreeSet::new();
            let mut native_weak = Vec::new();
            for object in objects {
                let address = object.data.as_ptr() as usize;
                if self.summaries.contains_key(&address) || self.generated_data.contains(&address) {
                    continue;
                }
                for symbol in &object.symbols {
                    if (symbol.storage_class == IMAGE_SYM_CLASS_EXTERNAL
                        && (symbol.section_number != 0 || symbol.value != 0))
                        || symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                    {
                        let name = object.symbol_name(symbol);
                        if symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL {
                            native_weak.push(name);
                        }
                        if !self.comdats.strong.ir_winners.contains(name) {
                            native.insert(std::str::from_utf8(name)?.to_owned());
                        }
                    }
                }
            }
            let bindings = bald_pe_lto_support::symbols::bindings(
                modules.iter().map(|input| input.metadata(session)),
                &module_positions,
                native_weak.into_iter(),
            )?;
            if !bindings.definition_positions.is_empty() {
                self.comdats.select_weak(&native_objects, &bindings, &native_positions)?;
            }
            let mut select = |probes: &[bald_llvm_lto_bridge::Probe<'_>]| {
                self.comdats.select(&native_objects, probes, (&native_positions, &module_positions), &bindings)
            };
            compilation.compile_selected(
                &worker,
                bald_llvm_lto_types::NativeSymbols {
                    native_prevailing: false,
                    definitions: &native.into_iter().collect::<Vec<_>>(),
                    visible: &self.visible.iter().cloned().collect::<Vec<_>>(),
                    interposable: &self.wrap.visible,
                    linker_redefined: !self.wrap.visible.is_empty(),
                },
                false,
                &mut select,
            )?
        };
        if bald_pe_lto_support::index_only(&self.tuning) {
            self.emitted = Some(Vec::new());
            return Ok(None);
        }
        if self.tuning.emit_llvm || self.tuning.emit_asm {
            self.emitted = Some(bald_pe_lto_support::emit::files(&self.output, generated, self.tuning.emit_asm));
            return Ok(None);
        }
        if !self.comdats.directives.is_empty() {
            generated.push(summary_object(machine, &self.comdats.directives, &[])?);
        }
        if let Some(includes) = self.optional.object(machine)? {
            generated.push(includes);
        }
        ensure!(generated.iter().all(|object| coff::is_coff(object)), "libLTO did not produce a supported COFF object");
        Ok(Some(
            generated
                .into_iter()
                .map(|mut object| {
                    if let Some(redirected) =
                        bald_pe_command_symbols::redirect::redirect_definitions(&object, &self.wrap.definitions)
                    {
                        object = redirected;
                    }
                    if let Some(renamed) = bald_pe_command_symbols::rewrite(&object, &self.wrap.renames) {
                        object = renamed;
                    }
                    let bytes = self.context.storage().retain(object).as_slice();
                    self.generated_data.insert(bytes.as_ptr() as usize);
                    bytes
                })
                .collect(),
        ))
    }
}
pub fn summary(machine: u16, metadata: &ModuleMetadata) -> Result<Vec<u8>> {
    summary_for_linker(machine, metadata, false)
}
/// Model GNU's optional weak declarations or LLD's archive demand explicitly.
pub fn summary_for_linker(machine: u16, metadata: &ModuleMetadata, lld: bool) -> Result<Vec<u8>> {
    summary_with_options(machine, metadata, &metadata.linker_options, lld)
}
fn summary_with_options(machine: u16, metadata: &ModuleMetadata, linker_options: &[u8], lld: bool) -> Result<Vec<u8>> {
    let mut symbols = Vec::new();
    for (name, attributes) in &metadata.symbols {
        // LLD reads weak IR undefineds as ordinary archive demand; native
        // COFF weak externals and GNU links keep their existing policy.
        let definition = attributes & 0x700;
        if attributes & 0x3800 == 0x800 || !lld && definition == 0x500 {
            continue;
        }
        let section = if matches!(definition, 0x400 | 0x500 | 0x200) { 0i16 } else { 1 };
        // Tentative definitions satisfy roots.
        let value = u32::from(definition == 0x200);
        symbols.push((name.as_slice(), section, value));
    }
    summary_object(machine, linker_options, &symbols)
}
