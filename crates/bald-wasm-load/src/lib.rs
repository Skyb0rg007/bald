#![forbid(unsafe_code)]
pub mod load;

use bald_wasm_options::Options;

use bald_wasm_archive::archive;

use bald_wasm_definitions::definitions;

use bald_wasm_dso::dso;

use bald_wasm_lto::lto;

use bald_wasm_validate::validate;
