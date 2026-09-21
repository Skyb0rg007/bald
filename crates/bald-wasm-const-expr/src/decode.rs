use super::{
    Decoded, Reference,
    instruction::{self, Sink},
};
use anyhow::Result;
use bald_wasm_binary::binary::{Reader, sint, uint};

impl Sink for Decoded {
    fn byte(&mut self, value: u8) {
        self.bytes.push(value);
    }
    fn bytes(&mut self, value: &[u8]) {
        self.bytes.extend_from_slice(value);
    }
    fn i32(&mut self, value: i32) {
        sint(&mut self.bytes, value);
    }
    fn i64(&mut self, value: i64) {
        bald_binary_write::write_sleb128(&mut self.bytes, value);
    }
    fn u32(&mut self, value: u32) {
        uint(&mut self.bytes, value);
    }
    #[inline]
    fn reference(&mut self, mut reference: Reference) {
        reference.start = self.bytes.len();
        if reference.signed {
            self.i64(i64::from(reference.index));
        } else {
            self.u32(reference.index);
        }
        reference.end = self.bytes.len();
        // Most element initializers need only one reference record.
        if self.references.is_empty() {
            self.references.reserve_exact(1);
        }
        self.references.push(reference);
    }
}

pub(super) fn read(reader: &mut Reader<'_>, passive: bool) -> Result<Decoded> {
    let mut expression = Decoded {
        bytes: Vec::new(),
        references: Vec::new(),
    };
    instruction::read::<false>(reader, passive, &mut expression)?;
    Ok(expression)
}
