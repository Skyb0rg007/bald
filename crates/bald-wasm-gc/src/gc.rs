use anyhow::Result;
use bald_wasm_gc_types::{Live, LiveInputs};
pub fn run<'ctx, 'a>(input: LiveInputs<'ctx, 'a>) -> Result<Live<'a>> {
    bald_wasm_gc_walk::walk(bald_wasm_gc_roots::prepare(input)?)
}
