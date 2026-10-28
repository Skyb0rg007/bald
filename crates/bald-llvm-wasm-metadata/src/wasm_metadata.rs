//! LLVM-matched reader for the Wasm driver's resolution fields.
//! No LLVM handles cross this boundary; reader and session remain thread-local.
use anyhow::{ensure, Result};
use bald_dynamic_library::library::DynamicLibrary;
use bald_llvm_lto_types::ModuleMetadata;
use std::{
    borrow::Cow,
    ffi::{c_char, c_void, CStr},
    path::Path,
};

pub const COMDAT: u32 = 1 << 31;

pub type Metadata<'a> = ModuleMetadata<Cow<'a, [u8]>>;

pub(super) type Emit = unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize, u32);
pub(super) type Read = unsafe extern "C" fn(*const c_char, usize, *mut c_void, Emit) -> u32;
pub struct Reader {
    _library: DynamicLibrary,
    producer: Vec<u8>,
    runtime: crate::runtime::Runtime,
}

impl Reader {
    pub fn open(path: &Path, runtime: &bald_llvm_lto_core::runtime::Runtime) -> Result<Self> {
        let _operation = bald_llvm_lto_core::runtime::operation()?;
        let llvm_version = runtime.version();
        let library = DynamicLibrary::open(path)?;
        runtime.check_helper(&library)?;
        bald_llvm_lto_core::runtime::keep_loaded(path)?;
        type Version = unsafe extern "C" fn() -> *const c_char;
        let version =
            bald_dynamic_library::symbol!(&library, "bald_wasm_metadata_version", Version);
        // SAFETY: this ABI returns a static NUL-terminated string
        // owned by the live library. Check null before reading it.
        let version = unsafe { version() };
        ensure!(!version.is_null(), "null Wasm metadata reader version");
        let version = unsafe { CStr::from_ptr(version) }.to_str()?;
        ensure!(
            llvm_version == format!("LLVM version {version}"),
            "Wasm metadata reader LLVM {version} does not match libLTO ({llvm_version})"
        );
        let producer =
            bald_dynamic_library::symbol!(&library, "bald_wasm_metadata_producer", Version);
        // SAFETY: the helper returns a static terminated string, copied while loaded.
        let producer = unsafe { producer() };
        ensure!(!producer.is_null(), "null LLVM metadata producer");
        let producer = unsafe { CStr::from_ptr(producer) }.to_bytes().to_vec();
        let runtime = crate::runtime::Runtime::open(&library)?;
        Ok(Self {
            _library: library,
            producer,
            runtime,
        })
    }

    /// Ask the compiling LLVM about runtime symbols it may introduce.
    pub fn runtime_libcalls(&self, triple: &[u8], inputs: &[&[u8]]) -> Result<Vec<String>> {
        let _operation = bald_llvm_lto_core::runtime::operation()?;
        self.runtime.symbols(triple, inputs, &self.producer)
    }

    pub fn comdats(&self, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        self.runtime.comdats(bytes)
    }

    /// Absent or mismatched LLVM symbol tables require libLTO metadata parsing.
    pub fn read<'a>(&self, bytes: &'a [u8]) -> Result<Option<Metadata<'a>>> {
        let tables = bald_llvm_irsymtab::bitstream::extract(bytes)?;
        if std::env::var_os("LLVM_OVERRIDE_PRODUCER").is_some() {
            return Ok(None);
        }
        crate::symtab::read(
            tables.symbols,
            tables.strings,
            &self.producer,
            tables.modules,
        )
    }
}
