// Previous global scanner, kept as an independent differential oracle.
use anyhow::{Result, bail, ensure};
use bald_wasm_binary::binary::Reader;
use bald_wasm_const_expr::global::GlobalRef;
pub fn read(s: &mut Reader<'_>) -> Result<Vec<GlobalRef>> {
    let bytes = s.bytes;
    let start = s.pos;
    let mut references = Vec::new();
    loop {
        match s.byte()? {
            0x0b => break,
            0x41 => {
                s.i32()?;
            }
            0x42 => {
                let mut reader = wasmparser::BinaryReader::new(&bytes[s.pos..], 0);
                reader.read_var_i64()?;
                s.take(reader.original_position().try_into()?)?;
            }
            0x43 => {
                s.take(4)?;
            }
            0x44 => {
                s.take(8)?;
            }
            op @ (0x23 | 0xd2) => {
                let operand = s.pos;
                let index = s.u32()?;
                references.push(GlobalRef {
                    start: operand - start,
                    end: s.pos - start,
                    kind: if op == 0x23 { 2 } else { 0 },
                    index,
                });
            }
            0xd0 => {
                let operand = s.pos;
                let mut reader = wasmparser::BinaryReader::new(&bytes[s.pos..], 0);
                let heap = reader.read_var_s33()?;
                s.take(reader.original_position() as usize)?;
                if heap >= 0 {
                    references.push(GlobalRef {
                        start: operand - start,
                        end: s.pos - start,
                        kind: 6,
                        index: heap as u32,
                    });
                }
            }
            0xfb => {
                let op = s.u32()?;
                ensure!(
                    matches!(op, 0 | 1 | 6 | 7 | 8 | 26 | 27 | 28),
                    "unsupported GC constant instruction {op}"
                );
                if matches!(op, 0 | 1 | 6 | 7 | 8) {
                    let operand = s.pos;
                    let index = s.u32()?;
                    references.push(GlobalRef {
                        start: operand - start,
                        end: s.pos - start,
                        kind: 6,
                        index,
                    });
                    if op == 8 {
                        s.u32()?;
                    }
                }
            }
            0x6a..=0x6c | 0x7c..=0x7e => {}
            op => bail!("unsupported global initializer opcode {op:#x}"),
        }
    }
    Ok(references)
}

pub fn compare(bytes: &[u8]) {
    // Also exercise nonzero section offsets and trailing data.
    for offset in [0, bytes.len().min(3)] {
        let mut old = Reader { bytes, pos: offset };
        let mut new = Reader { bytes, pos: offset };
        let expected = read(&mut old);
        let actual = bald_wasm_const_expr::global::read(&mut new);
        assert_eq!(
            expected.is_ok(),
            actual.is_ok(),
            "{bytes:?}: old={:?}, new={:?}",
            expected.as_ref().err(),
            actual.as_ref().err()
        );
        if let (Ok(a), Ok(b)) = (expected, actual) {
            assert_eq!(old.pos, new.pos, "{bytes:?}");
            assert_eq!(a, b, "{bytes:?}");
        }
    }
}
