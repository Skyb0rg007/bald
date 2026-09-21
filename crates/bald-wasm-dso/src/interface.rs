//! Interface records only. Limits and opaque table types retain the DSO reader's
//! binary grammar; allocation and execution validity belong to the runtime.
use anyhow::{Result, bail, ensure};
use bald_wasm_binary::binary::Reader;
use bald_wasm_instructions::{skip_expression, skip_value};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ExternalKind {
    Func,
    Table,
    Memory,
    Global,
    Tag,
    FuncExact,
}
impl ExternalKind {
    pub(crate) fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(match r.byte()? {
            0 => Self::Func,
            1 => Self::Table,
            2 => Self::Memory,
            3 => Self::Global,
            4 => Self::Tag,
            0x20 => Self::FuncExact,
            _ => bail!("invalid external kind"),
        })
    }
}
pub(crate) fn name<'a>(r: &mut Reader<'a>) -> Result<&'a str> {
    let name = r.name_ref()?;
    ensure!(name.len() <= 100_000, "interface name too long");
    Ok(name)
}
pub(crate) fn tag(r: &mut Reader<'_>) -> Result<u32> {
    ensure!(r.byte()? == 0, "invalid tag attributes");
    r.u32()
}
pub(crate) fn memory(r: &mut Reader<'_>) -> Result<bool> {
    let flags = r.byte()?;
    ensure!(flags & !15 == 0, "invalid memory limits flags");
    limits(r, flags)?;
    if flags & 8 != 0 {
        ensure!(r.u32()? < 64, "invalid custom page size");
    }
    Ok(flags & 4 != 0)
}
fn limits(r: &mut Reader<'_>, flags: u8) -> Result<()> {
    // The previous reader accepts u64 limits for both widths. The runtime
    // checks representability and minimum/maximum relationships.
    r.u64()?;
    if flags & 1 != 0 {
        r.u64()?;
    }
    Ok(())
}
pub(crate) fn table(r: &mut Reader<'_>, definition: bool) -> Result<()> {
    let initialized = definition && r.bytes.get(r.pos) == Some(&0x40);
    if initialized {
        r.byte()?;
        ensure!(r.byte()? == 0, "invalid table initializer prefix");
    }
    ensure!(
        !matches!(r.bytes.get(r.pos), Some(0x7b..=0x7f)),
        "table element must be a reference"
    );
    skip_value(r)?;
    let flags = r.byte()?;
    ensure!(flags & !7 == 0, "invalid table limits flags");
    limits(r, flags)?;
    if initialized {
        skip_expression(r)?;
    }
    Ok(())
}
#[derive(Clone, Copy)]
pub(crate) enum Import<'a> {
    Func(u32),
    Table,
    Memory(bool),
    Global(&'a [u8]),
    Tag(u32),
    Exact,
}
fn import<'a>(r: &mut Reader<'a>) -> Result<Import<'a>> {
    Ok(match ExternalKind::read(r)? {
        ExternalKind::Func => Import::Func(r.u32()?),
        ExternalKind::FuncExact => {
            r.u32()?;
            Import::Exact
        }
        ExternalKind::Table => {
            table(r, false)?;
            Import::Table
        }
        ExternalKind::Memory => Import::Memory(memory(r)?),
        ExternalKind::Tag => Import::Tag(tag(r)?),
        ExternalKind::Global => {
            let start = r.pos;
            skip_value(r)?;
            ensure!(r.byte()? <= 3, "invalid global flags");
            Import::Global(&r.bytes[start..r.pos])
        }
    })
}
pub(crate) fn imports<'a>(
    r: &mut Reader<'a>,
    mut emit: impl FnMut(Import<'a>) -> Result<()>,
) -> Result<()> {
    for _ in 0..r.u32()? {
        name(r)?;
        let item = name(r)?;
        match (item, r.bytes.get(r.pos)) {
            ("", Some(0x7f)) => {
                r.byte()?;
                for _ in 0..r.u32()? {
                    name(r)?;
                    emit(import(r)?)?;
                }
            }
            ("", Some(0x7e)) => {
                r.byte()?;
                let ty = import(r)?;
                for _ in 0..r.u32()? {
                    name(r)?;
                    emit(ty)?;
                }
            }
            _ => emit(import(r)?)?,
        }
    }
    Ok(())
}
pub(crate) struct Export<'a> {
    pub name: &'a str,
    pub kind: ExternalKind,
    pub index: u32,
}
