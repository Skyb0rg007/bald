//! LLVM relocatable link coordination.
use anyhow::Result;
use bald_wasm_object::object::Object;
use bald_wasm_options::Options;
pub fn link<'a>(
    opts: &Options,
    objects: &[Object<'a>],
    active: &[bool],
    defs: &bald_wasm_definitions::definitions::Definitions<'a>,
    roots: &[String],
) -> Result<Vec<u8>> {
    let plan = bald_wasm_partial_plan::plan(opts, objects, active, defs)?;
    bald_wasm_partial_emit::emit(opts, objects, active, roots, plan)
}
