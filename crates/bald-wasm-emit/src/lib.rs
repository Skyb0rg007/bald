#![forbid(unsafe_code)]
pub mod emit;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_compress::compress;

use bald_wasm_resolution::link;

use bald_wasm_object::object;

use bald_wasm_segments::segments;

use bald_wasm_strings::strings;

use bald_wasm_values::values;

use bald_wasm_wrap::wrap;
