use super::{Decoded, Reference};
use anyhow::{Result, bail, ensure};
use bald_wasm_binary::binary::{Reader, sint, sint64, uint};

fn reference(expression: &mut Decoded, kind: u8, index: u32, signed: bool) {
    let start = expression.bytes.len();
    if signed {
        sint64(&mut expression.bytes, i64::from(index));
    } else {
        uint(&mut expression.bytes, index);
    }
    // Most GC initializers have one reference. Vec's default first allocation
    // reserves four records and wastes memory across large element segments.
    if expression.references.is_empty() {
        expression.references.reserve_exact(1);
    }
    expression.references.push(Reference {
        start,
        end: expression.bytes.len(),
        kind,
        index,
        signed,
    });
}

pub(super) fn read(reader: &mut Reader<'_>, passive: bool) -> Result<Decoded> {
    let mut expression = Decoded {
        bytes: Vec::new(),
        references: Vec::new(),
    };
    loop {
        let opcode = reader.byte()?;
        ensure!(
            passive || matches!(opcode, 0x0b | 0xd0 | 0xd2),
            "extended active/declarative element initializers are unsupported"
        );
        expression.bytes.push(opcode);
        match opcode {
            0x0b => return Ok(expression),
            0x41 => sint(&mut expression.bytes, reader.i32()?),
            0x42 => sint64(&mut expression.bytes, reader.i64()?),
            0x43 => expression.bytes.extend_from_slice(reader.take(4)?),
            0x44 => expression.bytes.extend_from_slice(reader.take(8)?),
            0xfd => {
                ensure!(
                    reader.u32()? == 12,
                    "unsupported element constant instruction"
                );
                expression.bytes.push(12);
                expression.bytes.extend_from_slice(reader.take(16)?);
            }
            0x23 | 0xd2 => reference(
                &mut expression,
                if opcode == 0x23 { 2 } else { 0 },
                reader.u32()?,
                false,
            ),
            0xd0 => {
                let heap = bald_wasm_value_types::read_heap(reader)?;
                if heap < 0 {
                    sint64(&mut expression.bytes, heap);
                } else {
                    reference(&mut expression, 6, heap as u32, true);
                }
            }
            0xfb => {
                let subopcode = reader.u32()?;
                ensure!(
                    matches!(subopcode, 0 | 1 | 6 | 7 | 8 | 26 | 27 | 28),
                    "unsupported element constant instruction"
                );
                uint(&mut expression.bytes, subopcode);
                if matches!(subopcode, 0 | 1 | 6 | 7 | 8) {
                    reference(&mut expression, 6, reader.u32()?, false);
                    if subopcode == 8 {
                        uint(&mut expression.bytes, reader.u32()?);
                    }
                }
            }
            0x6a..=0x6c | 0x7c..=0x7e => {}
            _ => bail!("unsupported element constant instruction"),
        }
    }
}
