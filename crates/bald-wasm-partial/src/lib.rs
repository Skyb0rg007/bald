#![forbid(unsafe_code)]
pub mod partial;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_dwarf::dwarf;

use bald_wasm_emit::emit;

use bald_wasm_features::features;

use bald_wasm_resolution::link;

use bald_wasm_metadata::metadata;

use bald_wasm_object::object;

use bald_wasm_reports::reports;

use bald_wasm_segments::segments;

use bald_wasm_tables::tables;

use bald_wasm_types::types;

use bald_wasm_values::values;

use bald_wasm_wrap::wrap;
