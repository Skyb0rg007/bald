//! Bounded native data bodies whose exact copy may supply an input digest.
use bald_macho_types::{
    CPU_TYPE_ARM64, LC_BUILD_VERSION, LC_DYSYMTAB, LC_SEGMENT_64, LC_SYMTAB, MH_MAGIC_64, MH_OBJECT,
};
use std::ops::Range;

pub fn body(data: &[u8]) -> Option<Range<usize>> {
    if !(4 << 20..=64 << 20).contains(&data.len()) {
        return None;
    }
    let (base, object) = if data.starts_with(bald_ar::ARCHIVE_MAGIC) {
        sole_object(data)?
    } else {
        (0, data)
    };
    let body = object_body(object)?;
    let body = base.checked_add(body.start)?..base.checked_add(body.end)?;
    (body.len() >= 4 << 20 && body.start.checked_add(data.len() - body.end)? <= 64 << 10)
        .then_some(body)
}

fn object_body(data: &[u8]) -> Option<Range<usize>> {
    if word(data, 0)? != MH_MAGIC_64
        || word(data, 4)? != CPU_TYPE_ARM64 as u32
        || word(data, 12)? != MH_OBJECT
    {
        return None;
    }
    let count = word(data, 16)? as usize;
    let end = 32usize.checked_add(word(data, 20)? as usize)?;
    if count > 16 || end > data.len() {
        return None;
    }
    let mut metadata = [0..end, 0..0, 0..0];
    let mut ordinal = 0;
    let mut body = None;
    let mut empty_sections = Vec::new();
    let mut symtab = None;
    let header: bald_macho_types::MachHeader64 = bald_binary_read::pod(data, 0)?;
    // Every command lies within, and together they cover, the declared table.
    for (at, command, bytes) in bald_macho_read::command_iter(data, &header).ok()? {
        let (kind, size) = (command.cmd, bytes.len());
        match kind {
            LC_SEGMENT_64 => {
                if size < 72 {
                    return None;
                }
                let sections = word(data, at + 64)? as usize;
                if sections > 8 || 72 + 80 * sections != size {
                    return None;
                }
                for index in 0..sections {
                    ordinal += 1;
                    if ordinal > 8 {
                        return None;
                    }
                    let section = at + 72 + index * 80;
                    let len = usize::try_from(wide(data, section + 40)?).ok()?;
                    if word(data, section + 60)? != 0 {
                        return None;
                    }
                    if len == 0 {
                        empty_sections.push((ordinal, wide(data, section + 32)?));
                        continue;
                    }
                    let start = word(data, section + 48)? as usize;
                    let range = start..start.checked_add(len)?;
                    if range.end > data.len()
                        || word(data, section + 64)? != 0
                        || !matches!(
                            name(data.get(section..section + 16)?),
                            b"__data" | b"__const"
                        )
                        || !matches!(
                            name(data.get(section + 16..section + 32)?),
                            b"__DATA" | b"__DATA_CONST"
                        )
                        || body
                            .replace((range, ordinal, wide(data, section + 32)?))
                            .is_some()
                    {
                        return None;
                    }
                }
            }
            LC_SYMTAB => {
                let symbols_count = word(data, at + 12)? as usize;
                if size != 24 || !(1..=16).contains(&symbols_count) || symtab.is_some() {
                    return None;
                }
                let symbols = word(data, at + 8)? as usize;
                let strings = word(data, at + 16)? as usize;
                let string_len = word(data, at + 20)? as usize;
                let symbols_end = symbols.checked_add(16 * symbols_count)?;
                let strings_end = strings.checked_add(string_len)?;
                if symbols_end > data.len() || strings_end > data.len() {
                    return None;
                }
                metadata[1] = symbols..symbols_end;
                metadata[2] = strings..strings_end;
                symtab = Some((symbols, string_len, symbols_count));
            }
            LC_DYSYMTAB => {
                if size != 80
                    || [36, 44, 52, 60, 68, 76]
                        .into_iter()
                        .any(|offset| word(data, at + offset) != Some(0))
                {
                    return None;
                }
            }
            LC_BUILD_VERSION => {
                if size < 24 || word(data, at + 20)? as usize * 8 + 24 != size {
                    return None;
                }
            }
            _ => return None,
        }
    }
    let (body, ordinal, address) = body?;
    let (symbols, string_len, symbols_count) = symtab?;
    if metadata
        .iter()
        .any(|range| range.start < body.end && body.start < range.end)
    {
        return None;
    }
    let mut global = false;
    for index in 0..symbols_count {
        let symbol = symbols + index * 16;
        let kind = *data.get(symbol + 4)?;
        let section = usize::from(*data.get(symbol + 5)?);
        let value = wide(data, symbol + 8)?;
        if word(data, symbol)? as usize >= string_len || !matches!(kind, 0xe..=0xf) {
            return None;
        }
        if section == ordinal && value == address {
            global |= kind == 0xf;
        } else if kind != 0xe || !empty_sections.contains(&(section, value)) {
            return None;
        }
    }
    if !global {
        return None;
    }
    Some(body)
}

fn sole_object(data: &[u8]) -> Option<(usize, &[u8])> {
    let mut at = bald_ar::ARCHIVE_MAGIC.len();
    let mut names = &[][..];
    let mut found = None;
    let mut headers = Vec::new();
    let mut references = Vec::new();
    for _ in 0..16 {
        if at == data.len() {
            break;
        }
        let header = bald_ar::Header::at(data, at).ok()?;
        let member = header.regular_member(data, &mut names)?;
        if member.next <= at {
            return None;
        }
        if let Some(name) = member.name {
            if name.starts_with(b"__.SYMDEF") {
                if name.starts_with(b"__.SYMDEF_64") {
                    return None;
                }
                bsd_index(member.data, &mut references)?;
            } else {
                headers.push(at);
                if found.replace((member.offset, member.data)).is_some() {
                    return None;
                }
            }
        } else if header.name_field().starts_with(b"/ ") {
            let count = u32::from_be_bytes(member.data.get(..4)?.try_into().ok()?) as usize;
            if member.data.len() > 64 << 10 {
                return None;
            }
            for row in member
                .data
                .get(4..4usize.checked_add(count.checked_mul(4)?)?)?
                .as_chunks::<4>()
                .0
            {
                references.push(u32::from_be_bytes(*row) as usize);
            }
        } else if header.name_field().starts_with(b"/SYM64/") {
            return None;
        }
        at = member.next;
    }
    if at != data.len() || references.iter().any(|offset| !headers.contains(offset)) {
        return None;
    }
    found
}
fn bsd_index(data: &[u8], references: &mut Vec<usize>) -> Option<()> {
    if data.len() > 64 << 10 {
        return None;
    }
    let len = word(data, 0)? as usize;
    if !len.is_multiple_of(8) {
        return None;
    }
    let end = 4usize.checked_add(len)?;
    let strings = word(data, end)? as usize;
    data.get(end.checked_add(4)?..end.checked_add(4)?.checked_add(strings)?)?;
    for row in data.get(4..end)?.as_chunks::<8>().0 {
        if word(row, 0)? as usize >= strings {
            return None;
        }
        references.push(word(row, 4)? as usize);
    }
    Some(())
}
fn word(data: &[u8], at: usize) -> Option<u32> {
    Some(u32::from_le_bytes(
        data.get(at..at.checked_add(4)?)?.try_into().ok()?,
    ))
}
fn wide(data: &[u8], at: usize) -> Option<u64> {
    Some(u64::from_le_bytes(
        data.get(at..at.checked_add(8)?)?.try_into().ok()?,
    ))
}
fn name(bytes: &[u8]) -> &[u8] {
    &bytes[..bytes
        .iter()
        .position(|&byte| byte == 0)
        .unwrap_or(bytes.len())]
}
