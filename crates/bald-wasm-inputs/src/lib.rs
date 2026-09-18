#![forbid(unsafe_code)]
pub mod inputs;

use bald_wasm_options::Options;

use bald_wasm_archive::archive;

use bald_wasm_definitions::definitions;

use bald_wasm_object::object;

use bald_wasm_parse::parse;

use bald_wasm_reports::reports;
