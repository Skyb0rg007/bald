//! Matching LLVM supplies rebuilt tables, including producer/version upgrades.
use anyhow::{Context, Result, ensure};
use bald_dynamic_library::library::DynamicLibrary;
use bald_llvm_lto_adapter::adapter::Options;
use bald_llvm_lto_core::Lib;
use std::{
    ffi::{c_char, c_void},
    path::Path,
};
type Emit = unsafe extern "C" fn(*mut c_void, u32, *const c_char, usize, u32);
type Query = unsafe extern "C" fn(*const c_char, usize, *mut c_void, Emit) -> u32;
pub struct Reader {
    _runtime: Lib,
    _helper: DynamicLibrary,
    query: Query,
}
impl Reader {
    pub fn open(plugin: &str) -> Result<Self> {
        let plugin = Path::new(plugin).canonicalize()?;
        let directory = plugin.parent().context("LLVM plugin has no directory")?;
        let library = ["libLTO.so", "libLTO.dylib", "LTO.dll"]
            .iter()
            .map(|s| directory.join(s))
            .find(|p| p.is_file())
            .context("LLVMgold needs its matching libLTO for section metadata")?;
        let runtime = Lib::open_for_metadata(&library)?;
        let path = Options { build_missing: true, ..Default::default() }.tables_helper(&library, runtime.runtime())?;
        let helper = DynamicLibrary::open(&path)?;
        runtime.runtime().check_helper(&helper)?;
        let query = bald_dynamic_library::symbol!(&helper, "bald_lto_ir_tables", Query);
        Ok(Self { _runtime: runtime, _helper: helper, query })
    }
    pub fn tables(&self, data: &[u8]) -> Result<(Vec<u8>, Vec<u8>)> {
        unsafe extern "C" fn emit(ctx: *mut c_void, kind: u32, bytes: *const c_char, size: usize, _: u32) {
            // SAFETY: the synchronous matching helper emits a borrowed valid span.
            let output = unsafe { &mut *ctx.cast::<(Vec<u8>, Vec<u8>)>() };
            let value =
                if size == 0 { Vec::new() } else { unsafe { std::slice::from_raw_parts(bytes.cast(), size) }.to_vec() };
            match kind {
                1 => output.0 = value,
                2 => output.1 = value,
                _ => {}
            }
        }
        let mut output = (Vec::new(), Vec::new());
        // SAFETY: all views and the callback context outlive this synchronous call.
        let status = unsafe {
            (self.query)(data.as_ptr().cast(), data.len(), (&mut output as *mut (Vec<u8>, Vec<u8>)).cast(), emit)
        };
        ensure!(status == 1 && !output.0.is_empty(), "LLVM could not rebuild section metadata");
        ensure!(bald_llvm_irsymtab::has_symbol_layout(&output.0), "unsupported LLVM linker symbol-table layout");
        Ok(output)
    }
}
