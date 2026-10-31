use crate::{Descriptor, ENTRY, LIMIT, MIN_WINDOWS, ProofInput, SIZE_FLAG, WIDTH4_FLAG, word};
use bald_binary_read::read_u32_le as u32_at;
use bald_elf_types::{
    Arch, R_X86_64_SIZE32, R_X86_64_SIZE64, SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_MERGE,
};

pub(super) fn encode(existing: usize, input: ProofInput<'_>) -> Option<[u8; ENTRY]> {
    let ProofInput {
        section,
        arch,
        flags,
        body,
        records,
        windows,
        winhash,
    } = input;
    if existing >= LIMIT
        || arch != Arch::X86_64
        || flags & (SHF_ALLOC | SHF_EXECINSTR | SHF_COMPRESSED | SHF_MERGE) != SHF_ALLOC
        || windows.len() < MIN_WINDOWS
        || !records.len().is_multiple_of(24)
    {
        return None;
    }
    let &(first, end) = windows.first()?;
    let width = end.checked_sub(first)?;
    let stride = windows.get(1)?.0.checked_sub(first)?;
    let value = match width {
        4 => regular_value::<4>(body, windows, first, stride)?,
        8 => regular_value::<8>(body, windows, first, stride)?,
        _ => return None,
    };
    let sizes = records
        .as_chunks::<24>()
        .0
        .iter()
        .any(|r| matches!(u32_at(r, 8), Some(R_X86_64_SIZE32 | R_X86_64_SIZE64)));
    let mut bytes = [0u8; ENTRY];
    for (at, n) in [
        (0, section),
        (4, body.len()),
        (8, first),
        (12, stride),
        (16, windows.len()),
        (20, records.len()),
    ] {
        bytes[at..at + 4].copy_from_slice(&u32::try_from(n).ok()?.to_le_bytes());
    }
    if sizes || width == 4 {
        let count = u32_at(&bytes, 16)?
            | if sizes { SIZE_FLAG } else { 0 }
            | if width == 4 { WIDTH4_FLAG } else { 0 };
        bytes[16..20].copy_from_slice(&count.to_le_bytes());
    }
    bytes[24..32].copy_from_slice(&value.to_le_bytes());
    bytes[32..40].copy_from_slice(&winhash.to_le_bytes());
    bytes[40..56].copy_from_slice(&twox_hash::XxHash3_128::oneshot(records).to_le_bytes());
    bytes[56..64].copy_from_slice(&flags.to_le_bytes());
    Descriptor::read(&bytes)?;
    Some(bytes)
}

fn regular_value<const WIDTH: usize>(
    body: &[u8],
    windows: &[(usize, usize)],
    first: usize,
    stride: usize,
) -> Option<u64> {
    let value = word::<WIDTH>(body, first)?;
    for (i, &(start, end)) in windows.iter().enumerate() {
        if start != first.checked_add(i.checked_mul(stride)?)?
            || end != start.checked_add(WIDTH)?
            || word::<WIDTH>(body, start)? != value
        {
            return None;
        }
    }
    Some(value)
}
