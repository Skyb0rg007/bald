#![forbid(unsafe_code)]
mod heap;
pub mod load;

use bald_wasm_options::Options;

use bald_wasm_archive::archive;

use bald_wasm_dso::dso;

use bald_wasm_lto::lto;
