use super::Reference;
use anyhow::{Result, bail, ensure};
use bald_wasm_binary::binary::Reader;

// Static dispatch lets the global scanner omit every literal-emission operation.
// Each instruction is dispatched once, directly to its consumer.
pub(super) trait Sink {
    fn byte(&mut self, _value: u8) {}
    fn bytes(&mut self, _value: &[u8]) {}
    fn i32(&mut self, _value: i32) {}
    fn i64(&mut self, _value: i64) {}
    fn u32(&mut self, _value: u32) {}
    fn reference(&mut self, reference: Reference);
}

#[inline(always)]
fn reference(reader: &mut Reader<'_>, kind: u8) -> Result<Reference> {
    let start = reader.pos;
    let index = reader.u32()?;
    Ok(Reference {
        start,
        end: reader.pos,
        kind,
        index,
        signed: false,
    })
}

#[inline]
pub(super) fn read<const GLOBAL: bool>(
    reader: &mut Reader<'_>,
    passive: bool,
    sink: &mut impl Sink,
) -> Result<()> {
    loop {
        let opcode = reader.byte()?;
        ensure!(
            GLOBAL || passive || matches!(opcode, 0x0b | 0xd0 | 0xd2),
            "extended active/declarative element initializers are unsupported"
        );
        sink.byte(opcode);
        match opcode {
            0x0b => return Ok(()),
            0x41 => sink.i32(reader.i32()?),
            0x42 => sink.i64(reader.i64()?),
            0x43 => sink.bytes(reader.take(4)?),
            0x44 => sink.bytes(reader.take(8)?),
            0xfd if !GLOBAL => {
                ensure!(
                    reader.u32()? == 12,
                    "unsupported element constant instruction"
                );
                sink.u32(12);
                sink.bytes(reader.take(16)?);
            }
            0x23 | 0xd2 => sink.reference(reference(reader, if opcode == 0x23 { 2 } else { 0 })?),
            0xd0 => {
                let start = reader.pos;
                let heap = if GLOBAL {
                    let heap = reader.i33()?;
                    // A negative s33 spelled in five bytes is read as its low
                    // 32 bits, a type index, so the type-index checks apply.
                    if reader.pos - start == 5 && heap < 0 {
                        i64::from(heap as u32)
                    } else {
                        heap
                    }
                } else {
                    bald_wasm_value_types::read_heap(reader)?
                };
                if heap < 0 {
                    sink.i64(heap);
                } else {
                    sink.reference(Reference {
                        start,
                        end: reader.pos,
                        kind: 6,
                        index: heap as u32,
                        signed: true,
                    });
                }
            }
            0xfb => {
                let op = reader.u32()?;
                if !matches!(op, 0 | 1 | 6 | 7 | 8 | 26 | 27 | 28) {
                    if GLOBAL {
                        bail!("unsupported GC constant instruction {op}");
                    }
                    bail!("unsupported element constant instruction");
                }
                sink.u32(op);
                if matches!(op, 0 | 1 | 6 | 7 | 8) {
                    sink.reference(reference(reader, 6)?);
                }
                if op == 8 {
                    sink.u32(reader.u32()?);
                }
            }
            0x6a..=0x6c | 0x7c..=0x7e => {}
            _ if GLOBAL => bail!("unsupported global initializer opcode {opcode:#x}"),
            _ => bail!("unsupported element constant instruction"),
        }
    }
}
