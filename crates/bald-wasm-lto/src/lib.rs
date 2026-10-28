#![forbid(unsafe_code)]
mod comdat;
pub mod lto;

use bald_wasm_options::Options;

use bald_wasm_names::names;

pub mod replay;
