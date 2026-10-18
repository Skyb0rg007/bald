//! Previous value-type decoder shared by differential tests, benchmarks and fuzzers.
use anyhow::{Result, ensure};
use bald_wasm_binary::binary::Reader;
use wasm_encoder::{Encode, reencode::Reencode};

pub fn read_value(reader: &mut Reader<'_>) -> Result<u32> {
    let mut parser = wasmparser::BinaryReader::new(&reader.bytes[reader.pos..], 0);
    let value: wasmparser::ValType = parser.read()?;
    if let wasmparser::ValType::Ref(r) = value {
        ensure!(
            !matches!(
                r.heap_type(),
                wasmparser::HeapType::Exact(_)
                    | wasmparser::HeapType::Abstract { shared: true, .. }
                    | wasmparser::HeapType::Abstract {
                        ty: wasmparser::AbstractHeapType::Cont
                            | wasmparser::AbstractHeapType::NoCont,
                        ..
                    }
            ),
            "shared, exact and continuation reference types are unsupported"
        );
    }
    reader.take(parser.original_position() as usize)?;
    let mut bytes = Vec::new();
    wasm_encoder::reencode::RoundtripReencoder
        .val_type(value)?
        .encode(&mut bytes);
    let opcode = bytes[0];
    if matches!(opcode, 0x63 | 0x64) {
        let mut parser = wasmparser::BinaryReader::new(&bytes[1..], 0);
        let heap = parser.read_var_s33()?;
        ensure!((-64..1_000_000).contains(&heap), "invalid heap type index");
        Ok(u32::from(opcode) | (((heap + 64) as u32) << 9))
    } else {
        Ok(u32::from(opcode))
    }
}
pub fn read_global(reader: &mut Reader<'_>) -> Result<u32> {
    let value = read_value(reader)?;
    let mutable = reader.byte()?;
    ensure!(mutable <= 1, "invalid global mutability");
    Ok(value | (u32::from(mutable) << 8))
}
