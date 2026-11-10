//! Inspect only ELF section names before opening LLVM fat-object bitcode.
//! Native inputs never need symbol/relocation parsing or payload scanning here.
pub fn bitcode(data: &[u8]) -> Option<&[u8]> {
    if data.get(..4)? != b"\x7fELF" {
        return None;
    }
    let wide = match *data.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let be = match *data.get(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let number = |at: usize, width: usize| -> Option<usize> {
        let mut bytes = [0; 8];
        let field = data.get(at..at.checked_add(width)?)?;
        if be {
            bytes[8 - width..].copy_from_slice(field);
        } else {
            bytes[..width].copy_from_slice(field);
        }
        usize::try_from(if be { u64::from_be_bytes(bytes) } else { u64::from_le_bytes(bytes) }).ok()
    };
    let (table_at, entsize_at, count_at, names_at, offset_at, size_at, link_at, width, expected) =
        if wide { (40, 58, 60, 62, 24, 32, 40, 8, 64) } else { (32, 46, 48, 50, 16, 20, 24, 4, 40) };
    let table = number(table_at, width)?;
    let entry = number(entsize_at, 2)?;
    if entry != expected {
        return None;
    }
    let count = match number(count_at, 2)? {
        0 => number(table.checked_add(size_at)?, width)?,
        n => n,
    };
    let names = match number(names_at, 2)? {
        0xffff => number(table.checked_add(link_at)?, 4)?,
        n => n,
    };
    if names >= count {
        return None;
    }
    let section = |index: usize| table.checked_add(index.checked_mul(entry)?);
    let contents = |header: usize| -> Option<&[u8]> {
        let offset = number(header.checked_add(offset_at)?, width)?;
        let size = number(header.checked_add(size_at)?, width)?;
        data.get(offset..offset.checked_add(size)?)
    };
    data.get(table..table.checked_add(count.checked_mul(entry)?)?)?;
    let strings = contents(section(names)?)?;
    if !strings.windows(10).any(|window| window == b".llvm.lto\0") {
        return None;
    }
    for index in 0..count {
        let header = section(index)?;
        let name = strings.get(number(header, 4)?..)?;
        if name.starts_with(b".llvm.lto\0") {
            return contents(header);
        }
    }
    None
}
