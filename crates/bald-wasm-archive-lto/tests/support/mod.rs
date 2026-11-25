use bald_llvm_wasm_metadata::wasm_metadata::Metadata;
use std::borrow::Cow;

pub fn input(flags: u32) -> Metadata<'static> {
    Metadata {
        adapter_symbols_ordered: true,
        triple: b"wasm32-unknown-unknown".to_vec(),
        linker_options: Vec::new(),
        symbols: vec![(Cow::Borrowed(b"hook"), flags)],
    }
}
