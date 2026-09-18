#![forbid(unsafe_code)]
pub mod finish;

use bald_wasm_options::Options;

use bald_wasm_definitions::definitions;

use bald_wasm_function_names::function_names;

use bald_wasm_metadata::metadata;

use bald_wasm_output::output;

use bald_wasm_reports::reports;

use bald_wasm_segments::segments;

use bald_wasm_tables::tables;

use bald_wasm_validate::validate;
