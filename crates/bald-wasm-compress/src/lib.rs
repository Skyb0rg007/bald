#![forbid(unsafe_code)]
pub mod compress;

use bald_wasm_binary::binary;

use bald_wasm_resolution::link;

use bald_wasm_object::object;
