use anyhow::{bail, Context, Result};
use bald_llvm_lto_types::{CompileOptions, ModuleMetadata};
use std::{
    ffi::{c_char, c_void, CStr, CString},
    path::Path,
};
/// A symbol's visibility, as libLTO reports it.
pub const LTO_SYMBOL_DEFINITION_MASK: u32 = 0x0000_0700;
pub const LTO_SYMBOL_DEFINITION_UNDEFINED: u32 = 0x0000_0400;
pub const LTO_SYMBOL_DEFINITION_WEAKUNDEF: u32 = 0x0000_0500;
/// Position-independent, which is the only thing macOS executes.
pub const LTO_CODEGEN_PIC_MODEL_DYNAMIC: u32 = 1;

pub type LtoModule = *mut c_void;
pub type LtoCodeGen = *mut c_void;
pub type ModuleCreateFromMemory = unsafe extern "C" fn(*const c_void, usize) -> LtoModule;
pub type ModuleCreateLocal = unsafe extern "C" fn(*const c_void, usize, *const c_char) -> LtoModule;
pub type ModuleGetNumSymbols = unsafe extern "C" fn(LtoModule) -> u32;
pub type ModuleGetSymbolName = unsafe extern "C" fn(LtoModule, u32) -> *const c_char;
pub type ModuleGetSymbolAttribute = unsafe extern "C" fn(LtoModule, u32) -> u32;
pub type ModuleString = unsafe extern "C" fn(LtoModule) -> *const c_char;
pub type ModuleDispose = unsafe extern "C" fn(LtoModule);
pub type CodegenCreate = unsafe extern "C" fn() -> LtoCodeGen;
pub type CodegenDispose = unsafe extern "C" fn(LtoCodeGen);
pub type CodegenSetPicModel = unsafe extern "C" fn(LtoCodeGen, u32) -> bool;
pub type CodegenAddModule = unsafe extern "C" fn(LtoCodeGen, LtoModule) -> bool;
pub type CodegenAddMustPreserveSymbol = unsafe extern "C" fn(LtoCodeGen, *const c_char);
pub type CodegenWriteMerged = unsafe extern "C" fn(LtoCodeGen, *const c_char) -> bool;
pub type CodegenCompile = unsafe extern "C" fn(LtoCodeGen, *mut usize) -> *const c_void;
pub type GetErrorMessage = unsafe extern "C" fn() -> *const c_char;

use bald_dynamic_library::library;

pub mod thin;
pub use bald_llvm_lto_worker::worker;
pub use bald_llvm_wasm_metadata::wasm_metadata;
use library::DynamicLibrary;

pub struct Lib {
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
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn handle(&self) -> &DynamicLibrary {
        &self._handle
    }
    pub fn thin(&self) -> &thin::Api {
        &self.thin
    }

    pub fn open(path: &Path) -> Result<Self> {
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

    pub fn err(&self) -> String {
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

pub struct Module<'session> {
    raw: LtoModule,
    lib: &'session Lib,
}

impl<'session> Module<'session> {
    pub fn is_thin(&self) -> bool {
        // SAFETY: the module and its originating library are both live.
        unsafe { (self.lib.thin.is_thin)(self.raw) }
    }

    pub fn parse(lib: &'session Lib, data: &[u8]) -> Result<Self> {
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
    pub fn parse_metadata(lib: &'session Lib, data: &[u8]) -> Result<Self> {
        // SAFETY: the buffer and empty C path remain valid throughout the call.
        // The returned module owns its LLVM context until module_dispose.
        let raw =
            unsafe { (lib.module_create_local)(data.as_ptr().cast(), data.len(), c"".as_ptr()) };
        if raw.is_null() {
            bail!("libLTO could not read a bitcode module: {}", lib.err());
        }
        Ok(Self { raw, lib })
    }

    pub fn metadata(&self) -> ModuleMetadata {
        let module = self;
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
        ModuleMetadata {
            worker_symbols_ordered: false,
            triple: string(module.lib.module_target),
            linker_options: string(module.lib.module_linkeropts),
            symbols,
        }
    }

    #[inline]
    pub fn num_symbols(&self) -> u32 {
        // SAFETY: `raw` is a live module created by `self.lib`.
        unsafe { (self.lib.module_get_num_symbols)(self.raw) }
    }

    #[inline]
    pub fn symbol_attribute(&self, index: u32) -> u32 {
        assert!(index < self.num_symbols());
        // SAFETY: callers obtain `index` from `0..self.num_symbols()` and the
        // module stays live for this call.
        unsafe { (self.lib.module_get_symbol_attribute)(self.raw, index) }
    }

    pub fn symbol_name(&self, index: u32) -> Option<&[u8]> {
        assert!(index < self.num_symbols());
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

pub struct Codegen<'session> {
    raw: LtoCodeGen,
    lib: &'session Lib,
    // `lto_codegen_add_module` borrows rather than takes ownership. Keep every
    // accepted module alive until after `lto_codegen_dispose` has run.
    modules: Vec<Module<'session>>,
}

impl<'session> Codegen<'session> {
    pub fn new(lib: &'session Lib) -> Result<Self> {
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

    pub fn set_pic(&mut self, model: u32) -> Result<()> {
        // `true` means failure in this C API.
        // SAFETY: `raw` is the live code generator owned by this guard.
        if unsafe { (self.lib.codegen_set_pic_model)(self.raw, model) } {
            bail!("libLTO rejected the PIC model: {}", self.lib.err());
        }
        Ok(())
    }

    pub fn add_module(&mut self, module: Module<'session>) -> Result<()> {
        anyhow::ensure!(
            std::ptr::eq(self.lib, module.lib),
            "LTO module belongs to a different library"
        );
        // SAFETY: both handles were created by the same `Lib`; `modules`
        // retains the borrowed module until after codegen disposal.
        if unsafe { (self.lib.codegen_add_module)(self.raw, module.raw) } {
            bail!("libLTO rejected a bitcode module: {}", self.lib.err());
        }
        self.modules.push(module);
        Ok(())
    }

    pub fn preserve(&mut self, name: &[u8]) {
        if let Ok(name) = CString::new(name) {
            // SAFETY: the code generator is live and libLTO consumes the
            // NUL-terminated name during this call.
            unsafe { (self.lib.codegen_add_must_preserve_symbol)(self.raw, name.as_ptr()) };
        }
    }

    pub fn compile(&mut self, codegen_only: bool) -> Result<Vec<u8>> {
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

pub fn compile_full<'session, 'name>(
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
