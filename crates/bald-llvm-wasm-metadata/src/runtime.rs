//! Speculative runtime-symbol selection. LLVM supplies names and intrinsic IDs;
//! Rust owns the filtering rules and conservative fallback.
use crate::wasm_metadata::{Emit, Read};
use anyhow::Result;
use bald_dynamic_library::library::DynamicLibrary;
use std::{
    collections::BTreeSet,
    ffi::{c_char, c_void},
};

type Libcalls = unsafe extern "C" fn(*const c_char, usize, *mut c_void, Emit);
type Intrinsic = unsafe extern "C" fn(*const c_char, usize) -> u32;
pub(super) struct Runtime {
    libcalls: Libcalls,
    bitcode_symbols: Read,
    bitcode_comdats: Read,
    intrinsic: Intrinsic,
}
impl Runtime {
    pub fn open(library: &DynamicLibrary) -> Result<Self> {
        let intrinsic =
            bald_dynamic_library::symbol!(library, "bald_llvm_lookup_intrinsic", *const Intrinsic);
        // SAFETY: this export is an immutable function-pointer variable with
        // llvm-c/Core.h's LLVMLookupIntrinsicID signature. Reader retains the
        // helper and its LLVM dependencies for the lifetime of the copied pointer.
        let intrinsic = unsafe { intrinsic.read() };
        Ok(Self {
            libcalls: bald_dynamic_library::symbol!(
                library,
                "bald_wasm_runtime_libcalls",
                Libcalls
            ),
            bitcode_symbols: bald_dynamic_library::symbol!(
                library,
                "bald_wasm_bitcode_symbols",
                Read
            ),
            bitcode_comdats: bald_dynamic_library::symbol!(
                library,
                "bald_wasm_bitcode_comdats",
                Read
            ),
            intrinsic,
        })
    }
    pub fn comdats(&self, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        let mut names = Names::default();
        // SAFETY: synchronous callback borrows live buffers; Reader retains LLVM.
        let status = unsafe {
            (self.bitcode_comdats)(bytes.as_ptr().cast(), bytes.len(), names.context(), emit)
        };
        anyhow::ensure!(status == 1, "cannot read bitcode COMDATs");
        Ok(names.values)
    }
    pub fn symbols(&self, triple: &[u8], inputs: &[&[u8]], producer: &[u8]) -> Result<Vec<String>> {
        let mut names = Names::default();
        // SAFETY: Reader owns the live library; all buffers and callback state
        // remain live for each synchronous call. Callbacks retain only copies.
        unsafe { (self.libcalls)(triple.as_ptr().cast(), triple.len(), names.context(), emit) };
        let symbols = names
            .values
            .into_iter()
            .map(String::from_utf8)
            .collect::<Result<Vec<_>, _>>()?;
        // Older LLVM helpers return target-independent default ABI names.
        // Correct all known names, retaining future compiler entries, before
        // deciding which runtime definitions participate in Wasm LTO.
        let symbols = if matches!(
            triple.split(|&byte| byte == b'-').next(),
            Some(b"wasm32" | b"wasm64")
        ) {
            bald_lto_runtime_symbols::runtime_names(
                triple,
                Some(symbols.into_iter().map(String::into_bytes).collect()),
            )
            .into_iter()
            .map(|name| String::from_utf8(name).expect("runtime names are UTF-8"))
            .collect()
        } else {
            symbols
        };
        let mut used = Names {
            intrinsics_only: true,
            ..Default::default()
        };
        let mut readable = !inputs.is_empty();
        for bytes in inputs {
            match input_names(bytes, producer) {
                Ok(Some(names)) => used.values.extend(
                    names
                        .into_iter()
                        .filter(|name| name.starts_with(b"llvm."))
                        .map(<[u8]>::to_vec),
                ),
                Ok(None) => {
                    // A missing/incompatible table requires LLVM reconstruction.
                    // SAFETY: input, callback state and library remain live.
                    let status = unsafe {
                        (self.bitcode_symbols)(
                            bytes.as_ptr().cast(),
                            bytes.len(),
                            used.context(),
                            emit,
                        )
                    };
                    if status != 1 {
                        readable = false;
                        break;
                    }
                }
                // Malformed input must not narrow the speculative runtime set
                // or be silently retried through a different parser.
                Err(_) => {
                    readable = false;
                    break;
                }
            }
        }

        Ok(select(
            symbols,
            readable.then_some(used.values.as_slice()),
            |name| {
                // SAFETY: name and the LLVM library stay live throughout lookup.
                unsafe { (self.intrinsic)(name.as_ptr().cast(), name.len()) }
            },
        ))
    }
}
fn input_names<'a>(bytes: &'a [u8], producer: &[u8]) -> Result<Option<Vec<&'a [u8]>>> {
    let tables = bald_llvm_irsymtab::bitstream::extract(bytes)?;
    if std::env::var_os("LLVM_OVERRIDE_PRODUCER").is_some() {
        return Ok(None);
    }
    crate::symtab::names(tables.symbols, tables.strings, producer, tables.modules)
}
#[derive(Default)]
struct Names {
    values: Vec<Vec<u8>>,
    intrinsics_only: bool,
}
impl Names {
    fn context(&mut self) -> *mut c_void {
        (self as *mut Self).cast()
    }
}
unsafe extern "C" fn emit(
    context: *mut c_void,
    _kind: u32,
    data: *const c_char,
    len: usize,
    _flags: u32,
) {
    // SAFETY: LLVM calls synchronously with an exclusive Names and readable bytes.
    let output = unsafe { &mut *context.cast::<Names>() };
    let bytes = if len == 0 {
        &[]
    } else {
        unsafe { std::slice::from_raw_parts(data.cast(), len) }
    };
    // Some LLVM runtime tables include empty slots, which are not symbol names.
    if !bytes.is_empty() && (!output.intrinsics_only || bytes.starts_with(b"llvm.")) {
        output.values.push(bytes.to_vec());
    }
}
fn select(
    symbols: Vec<String>,
    used: Option<&[Vec<u8>]>,
    mut intrinsic: impl FnMut(&[u8]) -> u32,
) -> Vec<String> {
    let Some(used) = used else {
        return symbols;
    };
    if used
        .iter()
        .any(|name| name.starts_with(b"llvm.experimental.constrained."))
    {
        return symbols;
    }
    let used: BTreeSet<_> = used.iter().map(|name| intrinsic(name)).collect();
    // Optimizers routinely introduce memory operations and fused multiply-add.
    // Resolve their IDs through LLVM instead of depending on enum numbering.
    let always: BTreeSet<_> = [
        b"llvm.memcpy".as_slice(),
        b"llvm.memmove",
        b"llvm.memset",
        b"llvm.fma",
        b"llvm.fmuladd",
    ]
    .into_iter()
    .map(&mut intrinsic)
    .collect();
    symbols
        .into_iter()
        .filter(|name| {
            let mut full = [b"llvm.".as_slice(), name.as_bytes()].concat();
            let mut id = intrinsic(&full);
            if id == 0 && (name.ends_with('f') || name.ends_with('l')) {
                full.pop();
                id = intrinsic(&full);
            }
            id == 0 || always.contains(&id) || used.contains(&id)
        })
        .collect()
}

#[cfg(test)]
mod tests;
