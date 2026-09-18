//! Scan global initializers without copying or changing relocation byte offsets.
use super::{
    Reference,
    instruction::{self, Sink},
};
use anyhow::Result;
use bald_wasm_binary::binary::Reader;

#[derive(Debug, PartialEq, Eq)]
pub struct GlobalRef {
    pub start: usize,
    pub end: usize,
    pub kind: u8,
    pub index: u32,
}

struct Globals {
    start: usize,
    references: Vec<GlobalRef>,
}
impl Sink for Globals {
    fn reference(&mut self, r: Reference) {
        self.references.push(GlobalRef {
            start: r.start - self.start,
            end: r.end - self.start,
            kind: r.kind,
            index: r.index,
        });
    }
}

/// Consume one initializer and record references relative to its first opcode.
/// Original bytes, padded operands and the existing global instruction policy
/// are preserved. Relocation patching and symbol resolution remain with callers.
#[inline]
pub fn read(reader: &mut Reader<'_>) -> Result<Vec<GlobalRef>> {
    let mut globals = Globals {
        start: reader.pos,
        references: Vec::new(),
    };
    instruction::read::<true>(reader, true, &mut globals)?;
    Ok(globals.references)
}
