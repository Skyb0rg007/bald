//! Current source section-size guards.
/// Generic patching has already frozen section identity and symbol values.
pub fn full_head(data: &[u8], section: u32, value: u64) -> Option<bool> {
    if data.get(..5)? != b"\x7fELF\x02" {
        return None;
    }
    let big = match data.get(5)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let u64_at = |at: usize| -> Option<u64> {
        let bytes = data.get(at..at.checked_add(8)?)?.try_into().ok()?;
        Some(if big {
            u64::from_be_bytes(bytes)
        } else {
            u64::from_le_bytes(bytes)
        })
    };
    let stride: [u8; 2] = data.get(58..60)?.try_into().ok()?;
    let stride = if big {
        u16::from_be_bytes(stride)
    } else {
        u16::from_le_bytes(stride)
    };
    if stride != 64 {
        return None;
    }
    let table = usize::try_from(u64_at(40)?).ok()?;
    let at = table.checked_add((section as usize).checked_mul(64)?)?;
    let flags = u64_at(at.checked_add(8)?)?;
    let mut size = u64_at(at.checked_add(32)?)?;
    if flags & bald_elf_types::SHF_COMPRESSED != 0 {
        let payload = usize::try_from(u64_at(at.checked_add(24)?)?).ok()?;
        size = u64_at(payload.checked_add(8)?)?;
    }
    Some(flags & bald_elf_types::SHF_EXECINSTR != 0 && value.checked_add(4)? <= size)
}
