//! The linker's recursive type model and codec. Value types reuse Bald's packed
//! representation; only concrete references pass through the group remapper.
#![forbid(unsafe_code)]
use anyhow::{Result, bail, ensure};
use bald_wasm_binary::binary::{Reader, uint};
use bald_wasm_value_types::{concrete, read_value, write_value};

#[derive(Clone, Debug)]
pub struct FuncType {
    values: Box<[u32]>,
    params: usize,
}
impl FuncType {
    pub fn params(&self) -> &[u32] {
        &self.values[..self.params]
    }
    pub fn results(&self) -> &[u32] {
        &self.values[self.params..]
    }
}
#[derive(Clone, Copy, Debug)]
pub struct Field {
    pub value: u32,
    pub mutable: bool,
}
#[derive(Clone, Debug)]
pub enum Composite {
    Func(FuncType),
    Struct(Box<[Field]>),
    Array(Field),
}
#[derive(Clone, Debug)]
pub struct SubType {
    pub final_: bool,
    pub parent: Option<u32>,
    pub composite: Composite,
}

fn count(reader: &mut Reader<'_>, limit: u32) -> Result<usize> {
    let n = reader.u32()?;
    ensure!(n <= limit, "type count exceeds implementation limit");
    // Each item needs at least one byte; do not allocate from untrusted counts.
    ensure!(
        n as usize <= reader.bytes.len() - reader.pos,
        "truncated type list"
    );
    Ok(n as usize)
}
fn field(reader: &mut Reader<'_>) -> Result<Field> {
    let value = match reader.bytes.get(reader.pos) {
        Some(0x77 | 0x78) => u32::from(reader.byte()?),
        _ => read_value(reader)?,
    };
    let mutable = reader.byte()?;
    ensure!(mutable <= 1, "invalid field mutability");
    Ok(Field {
        value,
        mutable: mutable != 0,
    })
}
fn subtype(reader: &mut Reader<'_>) -> Result<SubType> {
    let mut opcode = reader.byte()?;
    let mut final_ = true;
    let mut parent = None;
    if matches!(opcode, 0x4f | 0x50) {
        final_ = opcode == 0x4f;
        let n = reader.u32()?;
        ensure!(n <= 1, "multiple supertypes are unsupported");
        if n == 1 {
            parent = Some(reader.u32()?);
        }
        opcode = reader.byte()?;
    }
    let composite = match opcode {
        0x60 => {
            let params = count(reader, 1000)?;
            let mut values = Vec::with_capacity(params);
            for _ in 0..params {
                values.push(read_value(reader)?);
            }
            let results = count(reader, 1000)?;
            for _ in 0..results {
                values.push(read_value(reader)?);
            }
            Composite::Func(FuncType {
                values: values.into_boxed_slice(),
                params,
            })
        }
        0x5f => {
            let n = count(reader, 10_000)?;
            let mut fields = Vec::with_capacity(n);
            for _ in 0..n {
                fields.push(field(reader)?);
            }
            Composite::Struct(fields.into_boxed_slice())
        }
        0x5e => Composite::Array(field(reader)?),
        _ => bail!("unsupported composite type {opcode:#x}"),
    };
    Ok(SubType {
        final_,
        parent,
        composite,
    })
}

pub fn read_group(reader: &mut Reader<'_>) -> Result<(Vec<SubType>, bool)> {
    let explicit = reader.bytes.get(reader.pos) == Some(&0x4e);
    let n = if explicit {
        reader.byte()?;
        count(reader, 1_000_000)?
    } else {
        1
    };
    let mut members = Vec::with_capacity(n);
    let mut modern = explicit;
    for _ in 0..n {
        let ty = subtype(reader)?;
        modern |= !ty.final_
            || ty.parent.is_some()
            || match &ty.composite {
                Composite::Func(f) => f
                    .values
                    .iter()
                    .any(|&v| !matches!(v, 0x7b..=0x7f | 0x70 | 0x6f | 0x69)),
                Composite::Struct(_) | Composite::Array(_) => true,
            };
        members.push(ty);
    }
    Ok((members, modern))
}

pub fn encode_group(
    group: &[SubType],
    remap: &mut impl FnMut(u32) -> Result<u32, String>,
) -> Result<Vec<u8>> {
    fn value(
        out: &mut Vec<u8>,
        v: u32,
        remap: &mut impl FnMut(u32) -> Result<u32, String>,
    ) -> Result<()> {
        if let Some(i) = concrete(v) {
            out.push(v as u8);
            // Shape keys deliberately use indices outside the packed-value range.
            bald_binary_write::write_sleb128(out, i64::from(remap(i).map_err(anyhow::Error::msg)?));
        } else {
            write_value(out, v);
        }
        Ok(())
    }
    let mut out = Vec::new();
    if group.len() != 1 {
        out.push(0x4e);
        uint(&mut out, group.len() as u32);
    }
    for ty in group {
        if !ty.final_ || ty.parent.is_some() {
            out.push(if ty.final_ { 0x4f } else { 0x50 });
            uint(&mut out, u32::from(ty.parent.is_some()));
            if let Some(i) = ty.parent {
                uint(&mut out, remap(i).map_err(anyhow::Error::msg)?);
            }
        }
        let fields: &[Field] = match &ty.composite {
            Composite::Func(f) => {
                out.push(0x60);
                for values in [f.params(), f.results()] {
                    uint(&mut out, values.len() as u32);
                    for &v in values {
                        value(&mut out, v, remap)?;
                    }
                }
                continue;
            }
            Composite::Struct(fields) => {
                out.push(0x5f);
                uint(&mut out, fields.len() as u32);
                fields
            }
            Composite::Array(f) => {
                out.push(0x5e);
                std::slice::from_ref(f)
            }
        };
        for f in fields {
            value(&mut out, f.value, remap)?;
            out.push(u8::from(f.mutable));
        }
    }
    Ok(out)
}
