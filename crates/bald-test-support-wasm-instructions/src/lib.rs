//! Previous wasmparser/wasm-encoder relocation operand walk, without object
//! symbol/segment bounds checks (those remain in bald-wasm-code-relocs).
use anyhow::{Result, ensure};
use bald_wasm_instructions::{Kind, Operand};
use std::cell::RefCell;
use wasm_encoder::reencode::Reencode;
struct Remap<F>(F);
impl<F: FnMut(u32) -> Result<u32, String>> Reencode for Remap<F> {
    type Error = String;
    fn type_index(&mut self, i: u32) -> Result<u32, wasm_encoder::reencode::Error<String>> {
        (self.0)(i).map_err(wasm_encoder::reencode::Error::UserError)
    }
}
fn operand(r: &mut wasmparser::BinaryReader<'_>, kind: Kind, output: &RefCell<Vec<Operand>>) -> Result<()> {
    let start = r.original_position() as usize;
    let index = r.read_var_u32()?;
    output.borrow_mut().push(Operand { kind, start, end: r.original_position() as usize, index });
    Ok(())
}
pub fn scan(bytes: &[u8]) -> Result<Vec<Operand>> {
    let output = RefCell::new(Vec::new());
    let checked = std::cell::Cell::new(0usize);
    let check = |r: &mut wasmparser::BinaryReader<'_>, signed: bool| -> Result<()> {
        let start = r.original_position() as usize;
        let index = if signed { r.read_var_s33()? } else { i64::from(r.read_var_u32()?) };
        if index >= 0 {
            checked.set(checked.get() + 1);
            output.borrow_mut().push(Operand {
                kind: Kind::Type,
                start,
                end: r.original_position() as usize,
                index: index as u32,
            });
        }
        Ok(())
    };
    let check_value = |r: &mut wasmparser::BinaryReader<'_>| -> Result<()> {
        let mut heap = r.clone();
        let _: wasmparser::ValType = r.read()?;
        if matches!(heap.read_u8()?, 0x63 | 0x64) {
            check(&mut heap, true)?;
        }
        Ok(())
    };
    let mut r = wasmparser::BinaryReader::new(bytes, 0);
    for _ in 0..r.read_var_u32()? {
        r.read_var_u32()?;
        check_value(&mut r)?;
    }
    let body = wasmparser::FunctionBody::new(wasmparser::BinaryReader::new(bytes, 0));
    let mut ops = body.get_operators_reader()?;
    while !ops.eof() {
        let (op, start) = ops.read_with_offset()?;
        checked.set(0);
        let mut expected = 0;
        Remap(|i| {
            expected += 1;
            Ok(i)
        })
        .instruction(op)
        .map_err(|e| anyhow::anyhow!("{e}"))?;
        let mut r = wasmparser::BinaryReader::new(&bytes[start as usize..], start);
        match r.read_u8()? {
            0x02 | 0x03 | 0x04 | 0x06 | 0x1f => {
                if matches!(r.clone().read_u8()?, 0x63 | 0x64) {
                    check_value(&mut r)?;
                } else {
                    check(&mut r, true)?;
                }
            }
            0x11 | 0x13 | 0x14 | 0x15 => check(&mut r, false)?,
            0x1c => {
                for _ in 0..r.read_var_u32()? {
                    check_value(&mut r)?;
                }
            }
            0xd0 => check(&mut r, true)?,
            0xd2 => operand(&mut r, Kind::Function, &output)?,
            0xfb => match r.read_var_u32()? {
                0..=8 | 11..=14 | 16 => check(&mut r, false)?,
                17 => {
                    check(&mut r, false)?;
                    check(&mut r, false)?;
                }
                20..=23 => check(&mut r, true)?,
                24 | 25 => {
                    r.read_u8()?; // cast flags
                    r.read_var_u32()?; // branch depth
                    check(&mut r, true)?;
                    check(&mut r, true)?;
                }
                9 | 18 => {
                    check(&mut r, false)?;
                    operand(&mut r, Kind::Data, &output)?;
                }
                10 | 19 => {
                    check(&mut r, false)?;
                    operand(&mut r, Kind::Element, &output)?;
                }
                _ => {}
            },
            0xfc => match r.read_var_u32()? {
                8 | 9 => operand(&mut r, Kind::Data, &output)?,
                12 => {
                    operand(&mut r, Kind::Element, &output)?;
                    operand(&mut r, Kind::Table, &output)?;
                }
                13 => operand(&mut r, Kind::Element, &output)?,
                _ => {}
            },
            _ => {}
        }
        ensure!(expected == checked.get(), "unsupported type-bearing instruction in GC object");
    }
    Ok(output.into_inner())
}
/// The pinned parser predates FP16. Dedicated scanner tests cover those
/// instructions and their immediates.
pub fn unsupported_fp16(error: &wasmparser::BinaryReaderError) -> bool {
    matches!(error.message(), "unknown 0xfc subopcode: 0x30" | "unknown 0xfc subopcode: 0x31")
        || error.message().strip_prefix("unknown 0xfd subopcode: 0x").is_some_and(|opcode| {
            u32::from_str_radix(opcode, 16).is_ok_and(|opcode| matches!(opcode, 0x120..=0x122 | 0x130..=0x14f))
        })
}

pub fn compare(bytes: &[u8]) {
    let old = scan(bytes);
    if old
        .as_ref()
        .err()
        .and_then(|error| error.downcast_ref::<wasmparser::BinaryReaderError>())
        .is_some_and(unsupported_fp16)
    {
        return;
    }
    let mut refs = Vec::new();
    let new = bald_wasm_instructions::scan(bytes, |r| {
        refs.push(r);
        Ok(())
    });
    assert_eq!(old.is_ok(), new.is_ok(), "{bytes:?}: old={:?} new={:?}", old.as_ref().err(), new.as_ref().err());
    if let Ok(expected) = old {
        assert_eq!(expected, refs, "{bytes:?}");
    }
}
