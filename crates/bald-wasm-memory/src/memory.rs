use anyhow::Result;
use bald_wasm_memory_types::{Memory, MemoryInputs};
pub fn run<'ctx, 'a>(input: MemoryInputs<'ctx, 'a>) -> Result<Memory<'ctx, 'a>> {
    bald_wasm_memory_values::assign(bald_wasm_memory_layout::layout(input)?)
}
