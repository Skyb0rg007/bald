#![forbid(unsafe_code)]
pub mod parse;

use bald_wasm_options::Options;

use bald_wasm_binary::binary;

use bald_wasm_code_relocs::code_relocs;

use bald_wasm_const_expr as elements;

use bald_wasm_input_relocs::input_relocs;

use bald_wasm_object::object;
