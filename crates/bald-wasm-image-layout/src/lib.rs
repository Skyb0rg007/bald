#![forbid(unsafe_code)]
pub mod layout;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_compress::compress;

use bald_wasm_definitions::definitions;

use bald_wasm_object::object;

use bald_wasm_segments::segments;

use bald_wasm_strings::strings;

use bald_wasm_tables::tables;

use bald_wasm_values::values;
