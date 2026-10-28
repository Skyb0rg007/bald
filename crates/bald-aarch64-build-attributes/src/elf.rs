//! Cold metadata reads for GNU --just-symbols donors.
use crate::CoreInfo;
use anyhow::{Result, ensure};

/// The donor's attributes must agree with its note, when both are present.
pub fn attributes_core(data: &[u8], mut core: Option<CoreInfo>) -> Result<Option<CoreInfo>> {
    if let Some((attributes, _, big, _)) = section(data, b".ARM.attributes")
        && let Some(value) = crate::read(attributes, big)?.pauth
    {
        ensure!(
            core.is_none_or(|old| old == value),
            "incompatible values of AArch64 PAuth core info in note and build attributes"
        );
        core = Some(value);
    }
    Ok(core)
}

/// A checked ELF section payload, alignment, byte order and class.
pub fn section<'a>(data: &'a [u8], wanted: &[u8]) -> Option<(&'a [u8], u64, bool, bool)> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let (elf32, big) = (*data.get(4)? == 1, *data.get(5)? == 2);
    let bytes = |at: usize, len: usize| -> Option<u64> {
        let field = data.get(at..at.checked_add(len)?)?;
        let mut value = 0u64;
        for index in 0..len {
            let byte = field[if big { index } else { len - 1 - index }];
            value = value << 8 | u64::from(byte);
        }
        Some(value)
    };
    let word = if elf32 { 4 } else { 8 };
    let (shoff, sizes) = if elf32 { (0x20, 0x2e) } else { (0x28, 0x3a) };
    let shoff = usize::try_from(bytes(shoff, word)?).ok()?;
    let entsize = usize::try_from(bytes(sizes, 2)?).ok()?;
    let count = usize::try_from(bytes(sizes + 2, 2)?).ok()?;
    let names = usize::try_from(bytes(sizes + 4, 2)?).ok()?;
    // (name, offset, size, alignment) of header `index`.
    let header = |index: usize| -> Option<(u64, u64, u64, u64)> {
        let at = shoff.checked_add(index.checked_mul(entsize)?)?;
        let field = |offset32: usize, offset64: usize, len: usize| {
            bytes(
                at.checked_add(if elf32 { offset32 } else { offset64 })?,
                len,
            )
        };
        Some((
            field(0, 0, 4)?,
            field(0x10, 0x18, word)?,
            field(0x14, 0x20, word)?,
            field(0x20, 0x30, word)?,
        ))
    };
    let count = if count == 0 {
        usize::try_from(header(0)?.2).ok()?
    } else {
        count
    };
    let names = if names == 0xffff {
        usize::try_from(bytes(shoff.checked_add(if elf32 { 24 } else { 40 })?, 4)?).ok()?
    } else {
        names
    };
    if entsize < if elf32 { 40 } else { 64 }
        || names >= count
        || shoff.checked_add(count.checked_mul(entsize)?)? > data.len()
    {
        return None;
    }
    let (_, table, table_size, _) = header(names)?;
    let table = data.get(usize::try_from(table).ok()?..)?;
    let table = table.get(..usize::try_from(table_size).ok()?)?;
    (1..count).find_map(|index| {
        let (name, offset, size, align) = header(index)?;
        let name = table.get(usize::try_from(name).ok()?..)?;
        if name.split(|&byte| byte == 0).next() != Some(wanted) {
            return None;
        }
        let start = usize::try_from(offset).ok()?;
        let end = start.checked_add(usize::try_from(size).ok()?)?;
        Some((data.get(start..end)?, align, big, elf32))
    })
}

/// GNU permits foreign-format symbol donors; their property namespace differs.
pub fn is_aarch64(data: &[u8]) -> bool {
    matches!(
        (data.get(5), data.get(18..20)),
        (Some(1), Some([183, 0])) | (Some(2), Some([0, 183]))
    )
}
