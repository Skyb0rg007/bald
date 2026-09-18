#![forbid(unsafe_code)]
pub mod reports;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_metadata::metadata;

use bald_wasm_object::object;

use bald_wasm_parse::parse;

use bald_wasm_values::reachable;
