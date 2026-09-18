#![forbid(unsafe_code)]
pub mod function_names;

#[cfg(test)]
use bald_wasm_binary::binary;

use bald_wasm_binary::debug_names;

use bald_wasm_resolution::link;

use bald_wasm_object::object;

#[cfg(test)]
use bald_wasm_parse::parse;
