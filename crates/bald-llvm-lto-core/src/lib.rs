pub mod cache;
pub mod runtime;
mod runtime_symbols;
use anyhow::{bail, Result};
use bald_dynamic_library::library::DynamicLibrary;
use bald_llvm_lto_types::ModuleMetadata;
use runtime::Runtime;
use std::{
    ffi::{c_char, c_void, CStr},
    path::Path,
};
/// A symbol's visibility, as libLTO reports it.
pub const LTO_SYMBOL_DEFINITION_MASK: u32 = 0x0000_0700;
pub const LTO_SYMBOL_DEFINITION_UNDEFINED: u32 = 0x0000_0400;
pub const LTO_SYMBOL_DEFINITION_WEAKUNDEF: u32 = 0x0000_0500;
pub type LtoModule = *mut c_void;
pub type ModuleCreateLocal = unsafe extern "C" fn(*const c_void, usize, *const c_char) -> LtoModule;
pub type ModuleGetNumSymbols = unsafe extern "C" fn(LtoModule) -> u32;
pub type ModuleGetSymbolName = unsafe extern "C" fn(LtoModule, u32) -> *const c_char;
pub type ModuleGetSymbolAttribute = unsafe extern "C" fn(LtoModule, u32) -> u32;
pub type ModuleString = unsafe extern "C" fn(LtoModule) -> *const c_char;
pub type ModuleDispose = unsafe extern "C" fn(LtoModule);
pub type GetErrorMessage = unsafe extern "C" fn() -> *const c_char;

pub struct Lib {
    runtime: Runtime,
    path: std::path::PathBuf,
    handle: DynamicLibrary,
    module_create_local: ModuleCreateLocal,
    module_get_num_symbols: ModuleGetNumSymbols,
    module_get_symbol_name: ModuleGetSymbolName,
    module_get_symbol_attribute: ModuleGetSymbolAttribute,
    module_dispose: ModuleDispose,
    module_target: ModuleString,
    module_linkeropts: ModuleString,
    get_error_message: GetErrorMessage,
}

impl Lib {
    /// Older libLTO runtimes can omit this optional archive-selection query.
    pub fn has_objc_category(&self, data: &[u8]) -> Result<Option<bool>> {
        type Query = unsafe extern "C" fn(*const c_void, usize) -> bool;
        // SAFETY: lookup is confined to this live library handle.
        let symbol = unsafe { self.handle.symbol(c"lto_module_has_objc_category".as_ptr()) };
        if symbol.is_null() {
            return Ok(None);
        }
        // SAFETY: the C API specifies this signature; serialize LLVM access.
        let query = unsafe { std::mem::transmute::<*mut c_void, Query>(symbol) };
        let _operation = runtime::operation()?;
        Ok(Some(unsafe { query(data.as_ptr().cast(), data.len()) }))
    }

    pub fn runtime_libcalls(&self) -> Result<Option<Vec<Vec<u8>>>> {
        runtime_symbols::query(self)
    }
    pub fn runtime(&self) -> &Runtime {
        &self.runtime
    }
    pub fn configure(&self, args: &[String]) -> Result<()> {
        self.runtime.configure(&self.handle, &self.path, args)
    }
    pub fn path(&self) -> &Path {
        &self.path
    }
    pub fn handle(&self) -> &DynamicLibrary {
        &self.handle
    }
    pub fn open(path: &Path) -> Result<Self> {
        bald_lto_built::require_lto()?;
        let _operation = runtime::operation()?;
        let handle = DynamicLibrary::open(path)?;
        Ok(Self {
            runtime: Runtime::read(&handle)?,
            module_create_local: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_create_in_local_context",
                ModuleCreateLocal
            ),
            module_get_num_symbols: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_get_num_symbols",
                ModuleGetNumSymbols
            ),
            module_get_symbol_name: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_get_symbol_name",
                ModuleGetSymbolName
            ),
            module_get_symbol_attribute: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_get_symbol_attribute",
                ModuleGetSymbolAttribute
            ),
            module_dispose: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_dispose",
                ModuleDispose
            ),
            module_target: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_get_target_triple",
                ModuleString
            ),
            module_linkeropts: bald_dynamic_library::symbol!(
                &handle,
                "lto_module_get_linkeropts",
                ModuleString
            ),
            get_error_message: bald_dynamic_library::symbol!(
                &handle,
                "lto_get_error_message",
                GetErrorMessage
            ),
            path: path.to_owned(),
            handle,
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

struct MetadataContext {
    raw: *mut c_void,
    dispose: unsafe extern "C" fn(*mut c_void),
}
impl Drop for MetadataContext {
    fn drop(&mut self) {
        // SAFETY: this guard owns the local code generator and its context.
        unsafe { (self.dispose)(self.raw) };
    }
}

pub struct Module<'session> {
    _operation: std::sync::MutexGuard<'static, ()>,
    raw: LtoModule,
    context: Option<MetadataContext>,
    lib: &'session Lib,
}

impl<'session> Module<'session> {
    /// Metadata-only modules must release their context with the module. They
    /// must never be passed to a code generator using the shared context.
    pub fn parse_metadata(lib: &'session Lib, data: &[u8]) -> Result<Self> {
        // SAFETY: the buffer and empty C path remain valid throughout the call.
        // The returned module owns its LLVM context until module_dispose.
        let operation = runtime::operation()?;
        let raw =
            unsafe { (lib.module_create_local)(data.as_ptr().cast(), data.len(), c"".as_ptr()) };
        if raw.is_null() {
            bail!("libLTO could not read a bitcode module: {}", lib.err());
        }
        Ok(Self {
            raw,
            context: None,
            lib,
            _operation: operation,
        })
    }

    /// Lazy metadata modules omit named metadata such as llvm.linker.options.
    /// Materialize it in a private codegen context, released with the module.
    pub fn parse_metadata_eager(lib: &'session Lib, data: &[u8]) -> Result<Self> {
        type Create = unsafe extern "C" fn() -> *mut c_void;
        type Dispose = unsafe extern "C" fn(*mut c_void);
        type Parse =
            unsafe extern "C" fn(*const c_void, usize, *const c_char, *mut c_void) -> LtoModule;
        let _operation = runtime::operation()?;
        let create = bald_dynamic_library::symbol!(
            lib.handle(),
            "lto_codegen_create_in_local_context",
            Create
        );
        let dispose = bald_dynamic_library::symbol!(lib.handle(), "lto_codegen_dispose", Dispose);
        let parse = bald_dynamic_library::symbol!(
            lib.handle(),
            "lto_module_create_in_codegen_context",
            Parse
        );
        // SAFETY: these typed symbols belong to the live libLTO handle.
        let raw = unsafe { create() };
        if raw.is_null() {
            bail!("libLTO could not create a metadata context: {}", lib.err());
        }
        let context = MetadataContext { raw, dispose };
        // SAFETY: the input and path outlive parsing; context remains owned here.
        let raw = unsafe { parse(data.as_ptr().cast(), data.len(), c"".as_ptr(), context.raw) };
        if raw.is_null() {
            bail!("libLTO could not read a bitcode module: {}", lib.err());
        }
        Ok(Self {
            _operation,
            raw,
            context: Some(context),
            lib,
        })
    }

    /// Copy only the autolink string when the caller needs no symbol metadata.
    pub fn linker_options(&self) -> Vec<u8> {
        // SAFETY: this live module owns the library's NUL-terminated string.
        let pointer = unsafe { (self.lib.module_linkeropts)(self.raw) };
        if pointer.is_null() {
            Vec::new()
        } else {
            unsafe { CStr::from_ptr(pointer) }.to_bytes().to_vec()
        }
    }

    pub fn metadata(&self) -> ModuleMetadata {
        let string = |get: ModuleString| {
            // SAFETY: the module and library remain live while the returned
            // library-owned, NUL-terminated string is copied.
            let p = unsafe { get(self.raw) };
            if p.is_null() {
                Vec::new()
            } else {
                unsafe { CStr::from_ptr(p) }.to_bytes().to_vec()
            }
        };
        let symbols = (0..self.num_symbols())
            .filter_map(|i| {
                self.symbol_name(i)
                    .map(|name| (name.to_vec(), self.symbol_attribute(i)))
            })
            .collect();
        ModuleMetadata {
            adapter_symbols_ordered: false,
            triple: string(self.lib.module_target),
            linker_options: self.linker_options(),
            symbols,
        }
    }

    #[inline]
    fn num_symbols(&self) -> u32 {
        // SAFETY: `raw` is a live module created by `self.lib`.
        unsafe { (self.lib.module_get_num_symbols)(self.raw) }
    }

    #[inline]
    fn symbol_attribute(&self, index: u32) -> u32 {
        assert!(index < self.num_symbols());
        // SAFETY: callers obtain `index` from `0..self.num_symbols()` and the
        // module stays live for this call.
        unsafe { (self.lib.module_get_symbol_attribute)(self.raw, index) }
    }

    fn symbol_name(&self, index: u32) -> Option<&[u8]> {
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
        // Release the owning context after the module and before the operation lock.
        drop(self.context.take());
    }
}
