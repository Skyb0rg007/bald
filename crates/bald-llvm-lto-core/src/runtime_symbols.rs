//! Copy optional runtime-libcall hints from the already selected libLTO.
use crate::{runtime, Lib};
use anyhow::{ensure, Result};
use std::ffi::{c_char, c_void, CStr};

type List = unsafe extern "C" fn(*mut usize) -> *const *const c_char;
type Create = unsafe extern "C" fn() -> *mut c_void;
type Dispose = unsafe extern "C" fn(*mut c_void);

pub(super) fn query(lib: &Lib) -> Result<Option<Vec<Vec<u8>>>> {
    // LLVM 19's lto.cpp returns data() from a temporary SmallVector, whose
    // destructor frees it before the C caller can copy any names. LLVM 18
    // returns a static ArrayRef and LLVM 20+ keeps persistent storage. Use
    // the existing target-aware fallback only for the affected runtime.
    if lib
        .runtime()
        .version()
        .strip_prefix("LLVM version ")
        .is_some_and(|version| version.split('.').next() == Some("19"))
    {
        return Ok(None);
    }
    let _operation = runtime::operation()?;
    let handle = lib.handle();
    // SAFETY: the handle remains live and the lookup name is terminated.
    let pointer = unsafe { handle.symbol(c"lto_runtime_lib_symbols_list".as_ptr()) };
    if pointer.is_null() {
        return Ok(None);
    }
    // SAFETY: this is the stable llvm-c/lto.h runtime-list signature.
    let list = unsafe { std::mem::transmute::<*mut c_void, List>(pointer) };
    let create = bald_dynamic_library::symbol!(handle, "lto_codegen_create", Create);
    let dispose = bald_dynamic_library::symbol!(handle, "lto_codegen_dispose", Dispose);
    // SAFETY: creating a generator initializes libLTO's target registry; both
    // entry points belong to this live runtime and the handle is released below.
    let generator = unsafe { create() };
    ensure!(!generator.is_null(), "libLTO could not initialize runtime symbols: {}", lib.err());
    let mut count = 0;
    // SAFETY: count is writable, and returned strings remain library-owned.
    let data = unsafe { list(&mut count) };
    let valid = count == 0 || !data.is_null();
    let mut names = Vec::new();
    if valid {
        for index in 0..count {
            // SAFETY: the public API returns `count` readable string pointers.
            let name = unsafe { *data.add(index) };
            if !name.is_null() {
                // SAFETY: runtime symbol names are NUL-terminated, borrowed
                // from libLTO; copy them before releasing the context.
                let bytes = unsafe { CStr::from_ptr(name) }.to_bytes();
                if !bytes.is_empty() {
                    names.push(bytes.to_vec());
                }
            }
        }
    }
    // SAFETY: this call owns exactly one live code-generator handle.
    unsafe { dispose(generator) };
    ensure!(valid, "libLTO returned a null runtime symbol list");
    // New LLVMs can return an empty unknown-target list. Callers then use
    // target-aware fallback facts rather than treating it as an empty ABI.
    Ok((!names.is_empty()).then_some(names))
}
