#![forbid(unsafe_code)]
pub mod select;

use bald_wasm_options::Options;

#[cfg(test)]
use bald_wasm_binary::binary;

use bald_wasm_definitions::definitions;

use bald_wasm_lto::lto;

#[cfg(test)]
use bald_wasm_names::names;

use bald_wasm_object::object;

#[cfg(test)]
use bald_wasm_parse::parse;

use bald_wasm_values::values;

use bald_wasm_variants::variants;
