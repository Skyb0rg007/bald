#![forbid(unsafe_code)]
mod discarded;
pub mod input_relocs;
use bald_wasm_object::object::{Chunk, Object, Symbol};

use bald_wasm_binary::binary;

use bald_wasm_object::object;
