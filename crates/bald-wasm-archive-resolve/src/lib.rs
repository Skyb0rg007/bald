#![forbid(unsafe_code)]
pub mod archive_resolve;

use bald_wasm_options::Options;

use bald_wasm_archive::archive;

use bald_wasm_definitions::definitions;

use bald_wasm_lto::lto;

use bald_wasm_names::names;

use bald_wasm_parse::parse;

use bald_wasm_reports::reports;

use bald_wasm_wrap::wrap;
