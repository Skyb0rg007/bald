//! Shared LLVM LTO interfaces for Mach-O, PE/COFF and WebAssembly.
//!
//! This is a DIFFERENT interface from the one `bald-lto` speaks. That crate
//! implements the GNU linker-plugin API (`ld-plugin.h`), where the compiler's
//! plugin drives the linker through callbacks; it is what gold and BFD use and
//! it does not exist on macOS. Here the linker drives instead: hand every
//! bitcode module to a code generator, say which symbols must survive, and get
//! back native objects to link normally.
//!
//! ThinLTO inputs use LLVM's parallel, cached ThinLTO pipeline. By default, mixed inputs
//! compile through separate full/ThinLTO generators with native symbol resolution
//! across that boundary; incompatible module flags are never merged.
//! An optional version-matched C++ worker coordinates prevailing definitions
//! across those pipelines without isolating each module when definitions overlap.
//!
//! The library is loaded dynamically on Unix and Windows. The driver supplies
//! its path, using `-lto_library` for Mach-O or `--lto-library` for PE. Use the
//! compiler's matching library because LLVM bitcode compatibility is versioned.

pub mod discovery;
use anyhow::{bail, Context, Result};
use std::ffi::{c_char, c_void, CStr, CString};
use std::path::Path;

/// LLVM bitcode, either bare or inside a Darwin wrapper.
///
/// `-flto` produces objects that are ONLY bitcode: nothing identifies them as
/// Mach-O, so a linker that dispatches on the first input's magic sends the
/// whole link to the wrong backend. bald did, and the symptom was "cannot find
/// -lSystem" — the ELF backend looking for a library that is not an ELF one.
pub fn is_bitcode(d: &[u8]) -> bool {
    d.starts_with(b"BC\xc0\xde") || d.starts_with(&0x0B17C0DEu32.to_le_bytes())
}

/// A symbol's visibility, as libLTO reports it.
const LTO_SYMBOL_DEFINITION_MASK: u32 = 0x0000_0700;
const LTO_SYMBOL_DEFINITION_UNDEFINED: u32 = 0x0000_0400;
const LTO_SYMBOL_DEFINITION_WEAKUNDEF: u32 = 0x0000_0500;
/// Position-independent, which is the only thing macOS executes.
const LTO_CODEGEN_PIC_MODEL_DYNAMIC: u32 = 1;

type LtoModule = *mut c_void;
type LtoCodeGen = *mut c_void;
type ModuleCreateFromMemory = unsafe extern "C" fn(*const c_void, usize) -> LtoModule;
type ModuleCreateLocal = unsafe extern "C" fn(*const c_void, usize, *const c_char) -> LtoModule;
type ModuleGetNumSymbols = unsafe extern "C" fn(LtoModule) -> u32;
type ModuleGetSymbolName = unsafe extern "C" fn(LtoModule, u32) -> *const c_char;
type ModuleGetSymbolAttribute = unsafe extern "C" fn(LtoModule, u32) -> u32;
type ModuleString = unsafe extern "C" fn(LtoModule) -> *const c_char;
type ModuleDispose = unsafe extern "C" fn(LtoModule);
type CodegenCreate = unsafe extern "C" fn() -> LtoCodeGen;
type CodegenDispose = unsafe extern "C" fn(LtoCodeGen);
type CodegenSetPicModel = unsafe extern "C" fn(LtoCodeGen, u32) -> bool;
type CodegenAddModule = unsafe extern "C" fn(LtoCodeGen, LtoModule) -> bool;
type CodegenAddMustPreserveSymbol = unsafe extern "C" fn(LtoCodeGen, *const c_char);
type CodegenWriteMerged = unsafe extern "C" fn(LtoCodeGen, *const c_char) -> bool;
type CodegenCompile = unsafe extern "C" fn(LtoCodeGen, *mut usize) -> *const c_void;
type GetErrorMessage = unsafe extern "C" fn() -> *const c_char;

mod full_worker;
mod library;
mod mixed;
pub use full_worker::maybe_run_worker;
mod thin;
pub mod wasm_metadata;
pub mod worker;
use library::DynamicLibrary;

struct Lib {
    path: std::path::PathBuf,
    _handle: DynamicLibrary,
    thin: thin::Api,
    module_create_from_memory: ModuleCreateFromMemory,
    module_create_local: ModuleCreateLocal,
    module_get_num_symbols: ModuleGetNumSymbols,
    module_get_symbol_name: ModuleGetSymbolName,
    module_get_symbol_attribute: ModuleGetSymbolAttribute,
    module_dispose: ModuleDispose,
    module_target: ModuleString,
    module_linkeropts: ModuleString,
    codegen_create: CodegenCreate,
    codegen_dispose: CodegenDispose,
    codegen_set_pic_model: CodegenSetPicModel,
    codegen_add_module: CodegenAddModule,
    codegen_add_must_preserve_symbol: CodegenAddMustPreserveSymbol,
    codegen_compile: CodegenCompile,
    codegen_only: CodegenCompile,
    codegen_write_merged: CodegenWriteMerged,
    get_error_message: GetErrorMessage,
}

impl Lib {
    fn open(path: &Path) -> Result<Self> {
        let handle = DynamicLibrary::open(path)?;
        Ok(Self {
            thin: thin::Api::load(&handle)?,
            module_create_from_memory: library::symbol!(
                &handle,
                "lto_module_create_from_memory",
                ModuleCreateFromMemory
            ),
            module_create_local: library::symbol!(
                &handle,
                "lto_module_create_in_local_context",
                ModuleCreateLocal
            ),
            module_get_num_symbols: library::symbol!(
                &handle,
                "lto_module_get_num_symbols",
                ModuleGetNumSymbols
            ),
            module_get_symbol_name: library::symbol!(
                &handle,
                "lto_module_get_symbol_name",
                ModuleGetSymbolName
            ),
            module_get_symbol_attribute: library::symbol!(
                &handle,
                "lto_module_get_symbol_attribute",
                ModuleGetSymbolAttribute
            ),
            module_dispose: library::symbol!(&handle, "lto_module_dispose", ModuleDispose),
            module_target: library::symbol!(&handle, "lto_module_get_target_triple", ModuleString),
            module_linkeropts: library::symbol!(&handle, "lto_module_get_linkeropts", ModuleString),
            codegen_create: library::symbol!(&handle, "lto_codegen_create", CodegenCreate),
            codegen_dispose: library::symbol!(&handle, "lto_codegen_dispose", CodegenDispose),
            codegen_set_pic_model: library::symbol!(
                &handle,
                "lto_codegen_set_pic_model",
                CodegenSetPicModel
            ),
            codegen_add_module: library::symbol!(
                &handle,
                "lto_codegen_add_module",
                CodegenAddModule
            ),
            codegen_add_must_preserve_symbol: library::symbol!(
                &handle,
                "lto_codegen_add_must_preserve_symbol",
                CodegenAddMustPreserveSymbol
            ),
            codegen_compile: library::symbol!(&handle, "lto_codegen_compile", CodegenCompile),
            codegen_only: library::symbol!(
                &handle,
                "lto_codegen_compile_optimized",
                CodegenCompile
            ),
            codegen_write_merged: library::symbol!(
                &handle,
                "lto_codegen_write_merged_modules",
                CodegenWriteMerged
            ),
            get_error_message: library::symbol!(&handle, "lto_get_error_message", GetErrorMessage),
            path: path.to_owned(),
            _handle: handle,
        })
    }

    fn err(&self) -> String {
        // SAFETY: the typed entry point came from this live libLTO handle.
        let p = unsafe { (self.get_error_message)() };
        if p.is_null() {
            return "(no message)".into();
        }
        // SAFETY: libLTO returns a NUL-terminated diagnostic owned by the
        // library; copy it before any subsequent libLTO call can replace it.
        unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned()
    }
}

struct Module<'session> {
    raw: LtoModule,
    lib: &'session Lib,
}

impl<'session> Module<'session> {
    fn parse(lib: &'session Lib, data: &[u8]) -> Result<Self> {
        // SAFETY: the slice supplies a valid pointer/length pair for this
        // synchronous parse call. libLTO owns the returned module state.
        let raw =
            unsafe { (lib.module_create_from_memory)(data.as_ptr() as *const c_void, data.len()) };
        if raw.is_null() {
            bail!("libLTO could not read a bitcode module: {}", lib.err());
        }
        Ok(Self { raw, lib })
    }

    /// Metadata-only modules must release their context with the module. They
    /// must never be passed to a code generator using the shared context.
    fn parse_metadata(lib: &'session Lib, data: &[u8]) -> Result<Self> {
        // SAFETY: the buffer and empty C path remain valid throughout the call.
        // The returned module owns its LLVM context until module_dispose.
        let raw =
            unsafe { (lib.module_create_local)(data.as_ptr().cast(), data.len(), c"".as_ptr()) };
        if raw.is_null() {
            bail!("libLTO could not read a bitcode module: {}", lib.err());
        }
        Ok(Self { raw, lib })
    }

    #[inline]
    fn num_symbols(&self) -> u32 {
        // SAFETY: `raw` is a live module created by `self.lib`.
        unsafe { (self.lib.module_get_num_symbols)(self.raw) }
    }

    #[inline]
    fn symbol_attribute(&self, index: u32) -> u32 {
        // SAFETY: callers obtain `index` from `0..self.num_symbols()` and the
        // module stays live for this call.
        unsafe { (self.lib.module_get_symbol_attribute)(self.raw, index) }
    }

    fn symbol_name(&self, index: u32) -> Option<&[u8]> {
        // SAFETY: callers obtain `index` from `0..self.num_symbols()` and the
        // module stays live for this call.
        let name = unsafe { (self.lib.module_get_symbol_name)(self.raw, index) };
        (!name.is_null()).then(|| {
            // SAFETY: a non-null symbol name returned by libLTO is
            // NUL-terminated and remains owned by this live module.
            unsafe { CStr::from_ptr(name) }.to_bytes()
        })
    }
}

impl Drop for Module<'_> {
    fn drop(&mut self) {
        // SAFETY: `raw` is owned by this guard and is disposed exactly once.
        unsafe { (self.lib.module_dispose)(self.raw) };
    }
}

struct Codegen<'session> {
    raw: LtoCodeGen,
    lib: &'session Lib,
    // `lto_codegen_add_module` borrows rather than takes ownership. Keep every
    // accepted module alive until after `lto_codegen_dispose` has run.
    modules: Vec<Module<'session>>,
}

impl<'session> Codegen<'session> {
    fn new(lib: &'session Lib) -> Result<Self> {
        // SAFETY: the typed entry point belongs to the live `lib` handle.
        let raw = unsafe { (lib.codegen_create)() };
        if raw.is_null() {
            bail!("libLTO could not create a code generator: {}", lib.err());
        }
        Ok(Self {
            raw,
            lib,
            modules: Vec::new(),
        })
    }

    fn set_pic(&mut self, model: u32) -> Result<()> {
        // `true` means failure in this C API.
        // SAFETY: `raw` is the live code generator owned by this guard.
        if unsafe { (self.lib.codegen_set_pic_model)(self.raw, model) } {
            bail!("libLTO rejected the PIC model: {}", self.lib.err());
        }
        Ok(())
    }

    fn add_module(&mut self, module: Module<'session>) -> Result<()> {
        // SAFETY: both handles were created by the same `Lib`; `modules`
        // retains the borrowed module until after codegen disposal.
        if unsafe { (self.lib.codegen_add_module)(self.raw, module.raw) } {
            bail!("libLTO rejected a bitcode module: {}", self.lib.err());
        }
        self.modules.push(module);
        Ok(())
    }

    fn preserve(&mut self, name: &[u8]) {
        if let Ok(name) = CString::new(name) {
            // SAFETY: the code generator is live and libLTO consumes the
            // NUL-terminated name during this call.
            unsafe { (self.lib.codegen_add_must_preserve_symbol)(self.raw, name.as_ptr()) };
        }
    }

    fn compile(&mut self, codegen_only: bool) -> Result<Vec<u8>> {
        if codegen_only {
            // The C API's compile_optimized path assumes a target machine was
            // initialized. Writing merged IR initializes it without optimizing
            // away interposable calls (LLVM 18 otherwise dereferences null).
            let directory = tempfile::tempdir()?;
            let path = directory.path().join("interposable.bc");
            #[cfg(windows)]
            let bytes = path
                .to_str()
                .context("LTO temporary path is not UTF-8")?
                .as_bytes();
            #[cfg(not(windows))]
            let bytes = path.as_os_str().as_encoded_bytes();
            let path = CString::new(bytes)?;
            // SAFETY: this generator and the terminated path are live; LLVM
            // writes the file synchronously and does not retain the path.
            if unsafe { (self.lib.codegen_write_merged)(self.raw, path.as_ptr()) } {
                bail!("LTO target initialization failed: {}", self.lib.err());
            }
        }
        let mut len = 0usize;
        // SAFETY: the code generator and every module it references are live;
        // `len` is writable for the duration of the call.
        let compile = if codegen_only {
            self.lib.codegen_only
        } else {
            self.lib.codegen_compile
        };
        let buffer = unsafe { compile(self.raw, &mut len) };
        if buffer.is_null() {
            bail!("LTO code generation failed: {}", self.lib.err());
        }
        // The buffer belongs to this code generator. Copy it before the guard
        // disposes the generator on return.
        // SAFETY: success gives a non-null buffer of exactly `len` bytes which
        // remains valid until this code generator is disposed.
        Ok(unsafe { std::slice::from_raw_parts(buffer as *const u8, len) }.to_vec())
    }
}

impl Drop for Codegen<'_> {
    fn drop(&mut self) {
        // SAFETY: `raw` is owned by this guard and is disposed exactly once.
        // Rust drops `modules` only after this method returns, satisfying
        // libLTO's borrowed-module lifetime requirement.
        unsafe { (self.lib.codegen_dispose)(self.raw) };
    }
}

/// What a bitcode module defines and what it still needs.
///
/// An archive member is pulled in only when it defines something the link is
/// looking for, and a bitcode member has no Mach-O symbol table to read that
/// from — libLTO is the only thing that can say. The undefined half matters
/// as much: one bitcode member may need another, so selection has to run to a
/// fixpoint just as it does for ordinary members.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ModuleSymbolKind {
    Defined,
    Undefined,
}

/// One loaded libLTO instance and symbol table for a single link.
///
/// Module and code-generator handles borrow this session, so native objects
/// are always disposed before the dynamic library is closed. Reusing the
/// session also makes archive scanning pay for `dlopen`/`dlsym` only once.
pub struct Session {
    lib: Lib,
    compiler_options: std::cell::RefCell<Option<Vec<CString>>>,
}

impl Session {
    /// Mixed full/Thin links benefit from coordinated prevailing definitions.
    /// Record every discovery probe so installing a worker defeats null reuse.
    pub fn native_worker(
        &self,
        explicit: Option<&Path>,
        modules: &[&[u8]],
        probe: impl FnMut(&Path) -> Result<()>,
    ) -> Result<Option<std::path::PathBuf>> {
        if explicit.is_none() {
            if modules.len() < 2 {
                return Ok(None);
            }
            let mut definitions = std::collections::HashMap::new();
            let mut shared = false;
            for data in modules {
                let module = Module::parse_metadata(&self.lib, data)?;
                // SAFETY: the module belongs to this live library.
                let full = !unsafe { (self.lib.thin.is_thin)(module.raw) };
                shared |= mixed::record_definitions(&module, full, &mut definitions);
                if shared {
                    break;
                }
            }
            if !shared {
                return Ok(None);
            }
        }
        worker::Options {
            executable: explicit.map(Path::to_owned),
            ..Default::default()
        }
        .discover(
            &self.lib.path,
            &self.version()?,
            explicit.is_some(),
            true,
            probe,
        )
    }

    /// Return `None` only when the worker requests legacy compilation for an
    /// unsupported native IR feature. Compiler errors remain errors.
    pub fn compile_native(
        &self,
        executable: &Path,
        modules: &[&[u8]],
        native_definitions: &[String],
        options: CompileOptions<'_>,
        pic: bool,
    ) -> Result<Option<Vec<Vec<u8>>>> {
        let identifiers: Vec<_> = (0..modules.len())
            .map(|i| format!("bald-module-{i}"))
            .collect();
        let modules: Vec<_> = modules
            .iter()
            .zip(&identifiers)
            .map(|(bytes, identifier)| worker::Module {
                identifier,
                bytes,
                resolutions: worker::Resolutions::Named(Default::default()),
            })
            .collect();
        let mut optimize = 2;
        let backend: Vec<_> = options
            .backend
            .iter()
            .filter_map(|arg| {
                if let Some(level) = arg
                    .strip_prefix("-O")
                    .filter(|level| matches!(*level, "0" | "1" | "2" | "3"))
                {
                    optimize = level.parse().unwrap();
                    None
                } else {
                    Some(arg.clone())
                }
            })
            .collect();
        match worker::compile_native(
            executable,
            worker::Request {
                options: &worker::Options::default(),
                modules: &modules,
                skipped: &[],
                output: Path::new("bald-lto"),
                optimize,
                threads: options.threads,
                pic,
                cache: options.cache_dir,
                llvm_args: &backend,
                io_ranges: true,
                in_process: None,
            },
            native_definitions,
        ) {
            Ok(objects) => Ok(Some(objects)),
            Err(error) if error.is::<worker::UnsupportedNativeResolution>() => Ok(None),
            Err(error) => Err(error),
        }
    }
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            compiler_options: std::cell::RefCell::new(None),
            lib: Lib::open(path)
                .with_context(|| format!("loading the LTO library {}", path.display()))?,
        })
    }

    fn compile_full<'session, 'name>(
        &'session self,
        data: &[&[u8]],
        modules: impl IntoIterator<Item = Module<'session>>,
        preserve: impl IntoIterator<Item = &'name [u8]>,
        model: u32,
        options: CompileOptions<'_>,
    ) -> Result<Vec<u8>> {
        if !options.backend.is_empty() {
            // LLVM's legacy C API applies some settings only to the first
            // full-LTO generator in a process. Isolate configured generators
            // so archive extraction rounds and mixed links honor them too.
            drop(modules);
            return full_worker::compile(&self.lib.path, data, preserve, model, options);
        }
        compile_full(&self.lib, modules, preserve, model)
    }

    fn configure(&self, options: CompileOptions<'_>) -> Result<()> {
        let mut values = vec![CString::new(format!(
            "-threads={}",
            options.threads.max(1)
        ))?];
        for value in options.backend {
            values.push(CString::new(value.as_bytes())?);
        }
        let mut configured = self.compiler_options.borrow_mut();
        if let Some(previous) = configured.as_ref() {
            anyhow::ensure!(previous == &values, "LLVM options changed within a session");
            return Ok(());
        }
        let pointers: Vec<_> = values.iter().map(|value| value.as_ptr()).collect();
        let count = i32::try_from(pointers.len())?;
        *configured = Some(values);
        // SAFETY: LLVM parses the options here. Keep their storage for every
        // subsequent generator, including legacy libraries that borrow argv.
        unsafe { (self.lib.thin.debug)(pointers.as_ptr(), count) };
        Ok(())
    }

    /// Version of the loaded library, used to match a resolution worker.
    pub fn version(&self) -> Result<String> {
        type Version = unsafe extern "C" fn() -> *const c_char;
        let get = library::symbol!(&self.lib._handle, "lto_get_version", Version);
        // SAFETY: the loaded library owns the static terminated version string.
        let p = unsafe { get() };
        anyhow::ensure!(!p.is_null(), "libLTO returned a null version");
        Ok(unsafe { CStr::from_ptr(p) }.to_string_lossy().into_owned())
    }

    /// Load LLVM and configure backend options before parsing any modules.
    /// LLVM's process-global option parser must be configured only once.
    pub fn open_with_options(path: &Path, options: &[String]) -> Result<Self> {
        let session = Self::open(path)?;
        if !options.is_empty() {
            type SetOptions = unsafe extern "C" fn(*const *const c_char, i32);
            let set_options =
                library::symbol!(&session.lib._handle, "lto_set_debug_options", SetOptions);
            let strings: Vec<_> = options
                .iter()
                .map(|s| CString::new(s.as_str()))
                .collect::<std::result::Result<_, _>>()?;
            let pointers: Vec<_> = strings.iter().map(|s| s.as_ptr()).collect();
            let count = pointers
                .len()
                .try_into()
                .context("too many LLVM backend options")?;
            // SAFETY: the typed function belongs to the live library; all strings
            // and the pointer array remain alive throughout this synchronous call.
            unsafe { set_options(pointers.as_ptr(), count) };
        }
        Ok(session)
    }

    /// Compile bitcode modules into position-independent native objects.
    ///
    /// `preserve` names the symbols that must survive: anything a non-bitcode
    /// object refers to, the entry point, and — for a dylib — everything it
    /// exports. Without them libLTO is free to internalise a definition and
    /// drop it, and the link then fails on a symbol the bitcode plainly defined.
    pub fn compile<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(
            modules,
            preserve,
            LTO_CODEGEN_PIC_MODEL_DYNAMIC,
            options,
            false,
        )
    }

    /// Use the target's default relocation model for PE/COFF code generation.
    pub fn compile_coff<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(modules, preserve, 3, options, false)
    }

    /// Compile a static WebAssembly link using LLVM's static relocation model.
    pub fn compile_wasm<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(modules, preserve, 0, options, false)
    }

    /// Preserve link-time interposition through the C API, which lacks LLVM
    /// LTO's per-symbol canInline resolution. Backend optimization still runs;
    /// cross-function IR optimization must not remove calls before wrapping.
    pub fn compile_interposable<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        options: CompileOptions<'_>,
        pic: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.compile_model(
            modules,
            preserve,
            if pic {
                LTO_CODEGEN_PIC_MODEL_DYNAMIC
            } else {
                0
            },
            options,
            true,
        )
    }

    fn compile_model<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        model: u32,
        options: CompileOptions<'_>,
        codegen_only: bool,
    ) -> Result<Vec<Vec<u8>>> {
        self.configure(options)?;
        let mut parsed = Vec::with_capacity(modules.len());
        let mut cross_references = Vec::new();
        for data in modules {
            let module = Module::parse(&self.lib, data)?;
            // SAFETY: the module belongs to this live library.
            if unsafe { (self.lib.thin.is_thin)(module.raw) } {
                for index in 0..module.num_symbols() {
                    if matches!(
                        module.symbol_attribute(index) & LTO_SYMBOL_DEFINITION_MASK,
                        LTO_SYMBOL_DEFINITION_UNDEFINED | LTO_SYMBOL_DEFINITION_WEAKUNDEF
                    ) {
                        if let Some(name) = module.symbol_name(index) {
                            cross_references.push(name.to_vec());
                        }
                    }
                }
                // ThinLTO borrows the original bitcode, not this parsed IR.
                // Keep only names so peak memory scales with backend workers.
                parsed.push(None);
            } else {
                parsed.push(Some(module));
            }
        }
        if !parsed.is_empty() && parsed.iter().all(Option::is_none) {
            return thin::compile(
                self,
                modules,
                preserve,
                &cross_references,
                model,
                options,
                codegen_only,
            );
        }
        if codegen_only {
            let mut codegen = Codegen::new(&self.lib)?;
            codegen.set_pic(model)?;
            for (module, data) in parsed.into_iter().zip(modules) {
                codegen.add_module(match module {
                    Some(module) => module,
                    None => Module::parse(&self.lib, data)?,
                })?;
            }
            for name in preserve {
                codegen.preserve(name);
            }
            return Ok(vec![codegen.compile(true)?]);
        }
        if parsed.iter().any(Option::is_none) {
            return mixed::compile(self, modules, parsed, preserve, model, options);
        }
        Ok(vec![self.compile_full(
            modules,
            parsed.into_iter().flatten(),
            preserve,
            model,
            options,
        )?])
    }

    /// Copy the metadata needed for format-specific symbol resolution.
    pub fn metadata(&self, data: &[u8]) -> Result<ModuleMetadata> {
        let module = Module::parse_metadata(&self.lib, data)?;
        let string = |get: ModuleString| {
            // SAFETY: the module and library remain live while the returned
            // library-owned, NUL-terminated string is copied.
            let p = unsafe { get(module.raw) };
            if p.is_null() {
                Vec::new()
            } else {
                unsafe { CStr::from_ptr(p) }.to_bytes().to_vec()
            }
        };
        let symbols = (0..module.num_symbols())
            .filter_map(|i| {
                module
                    .symbol_name(i)
                    .map(|name| (name.to_vec(), module.symbol_attribute(i)))
            })
            .collect();
        Ok(ModuleMetadata {
            worker_symbols_ordered: false,
            triple: string(self.lib.module_target),
            linker_options: string(self.lib.module_linkeropts),
            symbols,
        })
    }

    /// Visit each symbol while libLTO's module handle still owns its name.
    ///
    /// The callback must copy or intern names it wants to retain. Keeping this
    /// boundary borrowed avoids allocating a temporary `Vec<u8>` for every
    /// symbol merely to transfer it into the link's name table.
    pub fn visit_module_symbols(
        &self,
        data: &[u8],
        mut visit: impl FnMut(ModuleSymbolKind, &[u8]),
    ) -> Result<()> {
        let module = Module::parse(&self.lib, data)?;
        for index in 0..module.num_symbols() {
            let attribute = module.symbol_attribute(index);
            let Some(name) = module.symbol_name(index) else {
                continue;
            };
            let kind = match attribute & LTO_SYMBOL_DEFINITION_MASK {
                LTO_SYMBOL_DEFINITION_UNDEFINED | LTO_SYMBOL_DEFINITION_WEAKUNDEF => {
                    ModuleSymbolKind::Undefined
                }
                _ => ModuleSymbolKind::Defined,
            };
            visit(kind, name);
        }
        Ok(())
    }
}

/// Raw LLVM symbol attributes retain weak, common, visibility and COMDAT
/// distinctions until the target's resolver interprets them.
pub struct ModuleMetadata<Name = Vec<u8>> {
    /// The versioned reader guarantees LLVM InputFile's exact symbol order.
    pub worker_symbols_ordered: bool,
    pub triple: Vec<u8>,
    pub linker_options: Vec<u8>,
    pub symbols: Vec<(Name, u32)>,
}

impl<Name> ModuleMetadata<Name> {
    pub fn map_names<T>(self, mut convert: impl FnMut(Name) -> T) -> ModuleMetadata<T> {
        ModuleMetadata {
            worker_symbols_ordered: self.worker_symbols_ordered,
            triple: self.triple,
            linker_options: self.linker_options,
            symbols: self
                .symbols
                .into_iter()
                .map(|(name, flags)| (convert(name), flags))
                .collect(),
        }
    }
}

/// Compiler scheduling and persistent per-module object reuse.
#[derive(Clone, Copy)]
pub struct CompileOptions<'a> {
    pub threads: usize,
    pub cache_dir: Option<&'a Path>,
    pub backend: &'a [String],
}

fn compile_full<'session, 'name>(
    lib: &'session Lib,
    modules: impl IntoIterator<Item = Module<'session>>,
    preserve: impl IntoIterator<Item = &'name [u8]>,
    model: u32,
) -> Result<Vec<u8>> {
    let mut codegen = Codegen::new(lib)?;
    codegen.set_pic(model)?;
    for module in modules {
        codegen.add_module(module)?;
    }
    for name in preserve {
        codegen.preserve(name);
    }
    codegen.compile(false)
}
