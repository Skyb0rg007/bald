//! Grow one segment's start array without moving its import-record identities.
use bald_binary_read::{read_u16_le, read_u32_le};
use bald_macho_chain_encoding::{
    DYLD_CHAINED_PTR_64_OFFSET, DYLD_CHAINED_PTR_ARM64E_USERLAND, DYLD_CHAINED_PTR_START_MULTI,
    DYLD_CHAINED_PTR_START_NONE,
};

pub(super) fn grow(
    blob: &mut Vec<u8>,
    root: usize,
    pages: u16,
    offset: u64,
    page_size: u64,
    arm64e: bool,
) -> Result<(), String> {
    let starts = read_u32_le(blob, 4).ok_or("bad chained starts")? as usize;
    let imports = read_u32_le(blob, 8).ok_or("bad chained imports")? as usize;
    let symbols = read_u32_le(blob, 12).ok_or("bad chained symbols")? as usize;
    let count = read_u32_le(blob, starts).ok_or("bad chained segment count")? as usize;
    if root >= count {
        return Err("chained segment index is outside its table".into());
    }
    let infos = (0..count)
        .map(|index| read_u32_le(blob, starts + 4 + index * 4).ok_or("bad chained segment index"))
        .collect::<Result<Vec<_>, _>>()?;
    let old = infos[root] as usize;
    let mut record = Vec::new();
    let at;
    let end;
    if old == 0 {
        // Keep the records in segment order, as a full link writes them:
        // LLVM's reader rejects a record that starts before an earlier
        // segment's.
        at = (infos.iter().enumerate())
            .filter(|&(index, &info)| index > root && info != 0)
            .map(|(_, &info)| starts + info as usize)
            .min()
            .unwrap_or(imports);
        end = at;
        let size = 22 + usize::from(pages) * 2;
        record.extend_from_slice(&(size as u32).to_le_bytes());
        record.extend_from_slice(&(page_size as u16).to_le_bytes());
        record.extend_from_slice(
            &(if arm64e {
                DYLD_CHAINED_PTR_ARM64E_USERLAND
            } else {
                DYLD_CHAINED_PTR_64_OFFSET
            })
            .to_le_bytes(),
        );
        record.extend_from_slice(&offset.to_le_bytes());
        record.extend_from_slice(&0u32.to_le_bytes());
        record.extend_from_slice(&pages.to_le_bytes());
        record.resize(size, 0xff);
    } else {
        at = starts
            .checked_add(old)
            .ok_or("chained segment offset overflows")?;
        let size = read_u32_le(blob, at).ok_or("bad chained segment size")? as usize;
        let old_pages = read_u16_le(blob, at + 20).ok_or("bad chained page count")?;
        if old_pages >= pages {
            return Ok(());
        }
        let added = pages - old_pages;
        let old_end = at
            .checked_add(size)
            .ok_or("chained segment size overflows")?;
        let array_end = at + 22 + usize::from(old_pages) * 2;
        end = infos
            .iter()
            .copied()
            .filter(|&info| info != 0)
            .map(|info| starts + info as usize)
            .filter(|&other| other > at)
            .min()
            .unwrap_or(imports);
        if array_end > old_end
            || old_end > end
            || end > imports
            || end - old_end >= 8
            || blob
                .get(old_end..end)
                .is_none_or(|padding| padding.iter().any(|&byte| byte != 0))
        {
            return Err("chained segment padding or arrays are not canonical".into());
        }
        record.extend_from_slice(blob.get(at..at + 22).ok_or("bad chained segment")?);
        for page in 0..usize::from(old_pages) {
            let mut value =
                read_u16_le(blob, at + 22 + page * 2).ok_or("bad chained page start")?;
            if value != DYLD_CHAINED_PTR_START_NONE && value & DYLD_CHAINED_PTR_START_MULTI != 0 {
                let index = (value & !DYLD_CHAINED_PTR_START_MULTI)
                    .checked_add(added)
                    .filter(|&index| index < DYLD_CHAINED_PTR_START_MULTI)
                    .ok_or("chained overflow index exceeds 15 bits")?;
                value = index | DYLD_CHAINED_PTR_START_MULTI;
            }
            record.extend_from_slice(&value.to_le_bytes());
        }
        record.resize(record.len() + usize::from(added) * 2, 0xff);
        record.extend_from_slice(
            blob.get(array_end..old_end)
                .ok_or("bad chained overflow array")?,
        );
        let size = u32::try_from(record.len()).map_err(|_| "chained segment size exceeds u32")?;
        record[..4].copy_from_slice(&size.to_le_bytes());
        record[20..22].copy_from_slice(&pages.to_le_bytes());
    }
    record.resize(record.len().next_multiple_of(8), 0);
    let delta = record
        .len()
        .checked_sub(end - at)
        .ok_or("chained segment unexpectedly shrank")?;
    let new_imports = u32::try_from(
        imports
            .checked_add(delta)
            .ok_or("chained imports overflow")?,
    )
    .map_err(|_| "chained imports exceed u32")?;
    let new_symbols = u32::try_from(
        symbols
            .checked_add(delta)
            .ok_or("chained symbols overflow")?,
    )
    .map_err(|_| "chained symbols exceed u32")?;
    let mut pointers = Vec::with_capacity(count);
    for (index, &info) in infos.iter().enumerate() {
        let next = if index == root {
            at - starts
        } else if info != 0 && starts + info as usize >= end {
            (info as usize)
                .checked_add(delta)
                .ok_or("chained segment index overflows")?
        } else {
            info as usize
        };
        pointers.push(u32::try_from(next).map_err(|_| "chained segment offset exceeds u32")?);
    }
    blob.splice(at..end, record);
    for (index, value) in pointers.into_iter().enumerate() {
        blob[starts + 4 + index * 4..starts + 8 + index * 4].copy_from_slice(&value.to_le_bytes());
    }
    blob[8..12].copy_from_slice(&new_imports.to_le_bytes());
    blob[12..16].copy_from_slice(&new_symbols.to_le_bytes());
    Ok(())
}
