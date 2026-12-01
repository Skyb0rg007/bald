#![forbid(unsafe_code)]
pub mod files;
mod gc_names;
pub mod reports;
pub mod trace;

use bald_wasm_options::Options;

use bald_wasm_metadata::metadata;

use bald_wasm_object::object;

use bald_wasm_parse::parse;

use bald_wasm_values::reachable;
