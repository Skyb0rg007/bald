#![forbid(unsafe_code)]
pub mod gc;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_definitions::definitions;

use bald_wasm_resolution::link;

use bald_wasm_object::object;

use bald_wasm_values::reachable;

use bald_wasm_reports::reports;

use bald_wasm_tables::tables;

use bald_wasm_types::types;

use bald_wasm_values::values;

use bald_wasm_wrap::wrap;
