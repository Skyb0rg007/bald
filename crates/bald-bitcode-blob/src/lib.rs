//! Append standard blob blocks; never rewrite or re-encode module bodies.
use anyhow::{Result, ensure};
struct Writer {
    data: Vec<u8>,
    bit: usize,
}
impl Writer {
    fn bits(&mut self, value: u64, width: usize) {
        for i in 0..width {
            if self.bit / 8 == self.data.len() {
                self.data.push(0);
            }
            self.data[self.bit / 8] |= (((value >> i) & 1) as u8) << (self.bit % 8);
            self.bit += 1;
        }
    }
    fn vbr(&mut self, mut value: usize, width: usize) {
        let limit = 1 << (width - 1);
        loop {
            let rest = value >> (width - 1);
            self.bits(((value & (limit - 1)) | if rest != 0 { limit } else { 0 }) as u64, width);
            if rest == 0 {
                break;
            }
            value = rest;
        }
    }
    fn align(&mut self) {
        while !self.bit.is_multiple_of(32) {
            self.bits(0, 1);
        }
    }
    fn blob(&mut self, id: usize, bytes: &[u8]) -> Result<()> {
        self.bits(1, 2);
        self.vbr(id, 8);
        self.vbr(3, 4);
        self.align();
        let length = self.data.len();
        self.bits(0, 32);
        let begin = self.data.len();
        self.bits(2, 3);
        self.vbr(2, 5); // DEFINE_ABBREV, two operands
        self.bits(1, 1);
        self.vbr(1, 8); // literal record code 1
        self.bits(0, 1);
        self.bits(5, 3); // blob
        self.bits(4, 3);
        self.vbr(bytes.len(), 6);
        self.align();
        self.data.extend_from_slice(bytes);
        self.bit += bytes.len() * 8;
        self.align();
        self.bits(0, 3);
        self.align();
        let words = u32::try_from((self.data.len() - begin) / 4)?;
        self.data[length..length + 4].copy_from_slice(&words.to_le_bytes());
        Ok(())
    }
}
pub fn append(data: &[u8], symbols: &[u8], strings: &[u8]) -> Result<Vec<u8>> {
    ensure!(data.len().is_multiple_of(4), "unaligned bitcode file extent");
    let mut writer = Writer { data: data.to_vec(), bit: data.len() * 8 };
    writer.blob(25, symbols)?;
    writer.blob(23, strings)?;
    Ok(writer.data)
}
