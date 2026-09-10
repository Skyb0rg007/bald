//! Shared LLVM C LTO interface for Mach-O and PE/COFF.
//!
//! This is a DIFFERENT interface from the one `bald-lto` speaks. That crate
//! implements the GNU linker-plugin API (`ld-plugin.h`), where the compiler's
//! plugin drives the linker through callbacks; it is what gold and BFD use and
//! it does not exist on macOS. Here the linker drives instead: hand every
//! bitcode module to a code generator, say which symbols must survive, and get
//! back one native object to link normally.
//!
//! ThinLTO input (`-flto=thin`) links correctly through this path: its
//! bitcode carries a module summary that full-LTO code generation ignores, so
//! libLTO accepts it. But that is FULL LTO being performed on ThinLTO input.
//! What differs is build behaviour rather than output — ThinLTO's parallel,
//! incremental compilation needs the separate `thinlto_*` API, which is not
//! implemented here.
//!
//! The library is loaded dynamically on Unix and Windows. The driver supplies
//! its path, using `-lto_library` for Mach-O or `--lto-library` for PE. Use the
//! compiler's matching library because LLVM bitcode compatibility is versioned.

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
type CodegenCompile = unsafe extern "C" fn(LtoCodeGen, *mut usize) -> *const c_void;
type GetErrorMessage = unsafe extern "C" fn() -> *const c_char;

mod library;
use library::DynamicLibrary;

struct Lib {
    _handle: DynamicLibrary,
    module_create_from_memory: ModuleCreateFromMemory,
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
    get_error_message: GetErrorMessage,
}

impl Lib {
    fn open(path: &Path) -> Result<Self> {
        let handle = DynamicLibrary::open(path)?;
        macro_rules! sym {
            ($n:literal, $ty:ty) => {{
                let name = CString::new($n).unwrap();
                // SAFETY: `handle` remains live in `Lib`, and `name` is a
                // NUL-terminated symbol name for the duration of this call.
                let p = unsafe { handle.symbol(name.as_ptr()) };
                if p.is_null() {
                    bail!("{} has no {}", path.display(), $n);
                }
                // SAFETY: libLTO publishes this name with the C signature
                // recorded by the corresponding type alias above.
                unsafe { std::mem::transmute::<*mut c_void, $ty>(p) }
            }};
        }
        Ok(Self {
            module_create_from_memory: sym!(
                "lto_module_create_from_memory",
                ModuleCreateFromMemory
            ),
            module_get_num_symbols: sym!("lto_module_get_num_symbols", ModuleGetNumSymbols),
            module_get_symbol_name: sym!("lto_module_get_symbol_name", ModuleGetSymbolName),
            module_get_symbol_attribute: sym!(
                "lto_module_get_symbol_attribute",
                ModuleGetSymbolAttribute
            ),
            module_dispose: sym!("lto_module_dispose", ModuleDispose),
            module_target: sym!("lto_module_get_target_triple", ModuleString),
            module_linkeropts: sym!("lto_module_get_linkeropts", ModuleString),
            codegen_create: sym!("lto_codegen_create", CodegenCreate),
            codegen_dispose: sym!("lto_codegen_dispose", CodegenDispose),
            codegen_set_pic_model: sym!("lto_codegen_set_pic_model", CodegenSetPicModel),
            codegen_add_module: sym!("lto_codegen_add_module", CodegenAddModule),
            codegen_add_must_preserve_symbol: sym!(
                "lto_codegen_add_must_preserve_symbol",
                CodegenAddMustPreserveSymbol
            ),
            codegen_compile: sym!("lto_codegen_compile", CodegenCompile),
            get_error_message: sym!("lto_get_error_message", GetErrorMessage),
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

    fn compile(&mut self) -> Result<Vec<u8>> {
        let mut len = 0usize;
        // SAFETY: the code generator and every module it references are live;
        // `len` is writable for the duration of the call.
        let buffer = unsafe { (self.lib.codegen_compile)(self.raw, &mut len) };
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
}

impl Session {
    pub fn open(path: &Path) -> Result<Self> {
        Ok(Self {
            lib: Lib::open(path)
                .with_context(|| format!("loading the LTO library {}", path.display()))?,
        })
    }

    /// Compile every bitcode module into one position-independent native object.
    ///
    /// `preserve` names the symbols that must survive: anything a non-bitcode
    /// object refers to, the entry point, and — for a dylib — everything it
    /// exports. Without them libLTO is free to internalise a definition and
    /// drop it, and the link then fails on a symbol the bitcode plainly defined.
    pub fn compile<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
    ) -> Result<Vec<u8>> {
        self.compile_model(modules, preserve, LTO_CODEGEN_PIC_MODEL_DYNAMIC)
    }

    /// Use the target's default relocation model for PE/COFF code generation.
    pub fn compile_coff<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
    ) -> Result<Vec<u8>> {
        self.compile_model(modules, preserve, 3)
    }

    fn compile_model<'name>(
        &self,
        modules: &[&[u8]],
        preserve: impl IntoIterator<Item = &'name [u8]>,
        model: u32,
    ) -> Result<Vec<u8>> {
        let mut codegen = Codegen::new(&self.lib)?;
        codegen.set_pic(model)?;
        for data in modules {
            let module = Module::parse(&self.lib, data)?;
            codegen.add_module(module)?;
        }
        for name in preserve {
            codegen.preserve(name);
        }
        codegen.compile()
    }

    /// Copy the metadata needed for format-specific symbol resolution.
    pub fn metadata(&self, data: &[u8]) -> Result<ModuleMetadata> {
        let module = Module::parse(&self.lib, data)?;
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
pub struct ModuleMetadata {
    pub triple: Vec<u8>,
    pub linker_options: Vec<u8>,
    pub symbols: Vec<(Vec<u8>, u32)>,
}
