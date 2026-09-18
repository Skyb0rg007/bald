#![forbid(unsafe_code)]
pub mod reachability;

#[cfg(test)]
use bald_wasm_binary::binary;

use bald_wasm_definitions::definitions;

use bald_wasm_resolution::link;

use bald_wasm_object::object;

#[cfg(test)]
use bald_wasm_parse::parse;

use bald_wasm_values::reachable;

use bald_wasm_values::values;
