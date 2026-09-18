#![forbid(unsafe_code)]
pub mod wrap;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_resolution::link;

use bald_wasm_lto::lto;

use bald_wasm_names::names;

use bald_wasm_object::object;

use bald_wasm_parse::parse;
