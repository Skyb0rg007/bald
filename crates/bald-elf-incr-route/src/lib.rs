//! Deferred same-arithmetic route changes require a selected-target proof.
#![forbid(unsafe_code)]
use bald_elf_types::{
    Arch, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_NONE, R_X86_64_PC32, R_X86_64_PC64,
    R_X86_64_PLT32,
};
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct Change {
    pub blob_offset: usize,
    pub section: u32,
    pub ordinal: u32,
}
pub fn equivalent(arch: Arch, old: &[u8; 24], new: &[u8; 24]) -> bool {
    let kind = |v: &[u8; 24]| u32::from_le_bytes(v[8..12].try_into().expect("fixed record"));
    arch == Arch::X86_64
        && old[12..24] == new[12..24]
        && kind(old) != kind(new)
        && matches!(kind(old), R_X86_64_PC32 | R_X86_64_PLT32)
        && matches!(kind(new), R_X86_64_PC32 | R_X86_64_PLT32)
}

/// Changes whose record coordinates and every scalar input except type agree.
/// These still require the selected non-preemptible route proof at consumption.
pub fn type_only(arch: Arch, old: &[u8], new: &[u8]) -> Option<Vec<(u32, u32)>> {
    if arch != Arch::X86_64 || old.len() != new.len() || !old.len().is_multiple_of(24) {
        return None;
    }
    let mut changed = Vec::new();
    for (ordinal, (old, new)) in old
        .as_chunks::<24>()
        .0
        .iter()
        .zip(new.as_chunks::<24>().0)
        .enumerate()
    {
        let kind = u32::from_le_bytes(old[8..12].try_into().ok()?);
        if !matches!(
            kind,
            R_X86_64_NONE
                | R_X86_64_64
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_PC32
                | R_X86_64_PLT32
                | R_X86_64_PC64
        ) {
            return None;
        }
        if old == new {
            continue;
        }
        if old[..8] != new[..8] || !equivalent(arch, old, new) {
            return None;
        }
        changed.push((
            u32::try_from(ordinal).ok()?,
            u32::from_le_bytes(new[8..12].try_into().ok()?),
        ));
    }
    (!changed.is_empty()).then_some(changed)
}

/// Deferred scalar edits keep field coordinates and require selected-binding
/// proofs before any output/cache transaction can consume them.
pub struct ScalarChange {
    pub ordinal: u32,
    pub words: [u32; 4],
    pub mask: u8,
}
pub fn scalar_changes(arch: Arch, old: &[u8], new: &[u8]) -> Option<Vec<ScalarChange>> {
    if arch != Arch::X86_64 || old.len() != new.len() || !old.len().is_multiple_of(24) {
        return None;
    }
    let mut changes = Vec::new();
    for (ordinal, (old, new)) in old
        .as_chunks::<24>()
        .0
        .iter()
        .zip(new.as_chunks::<24>().0)
        .enumerate()
    {
        let kind =
            |row: &[u8; 24]| u32::from_le_bytes(row[8..12].try_into().expect("fixed record"));
        if !matches!(
            kind(old),
            R_X86_64_NONE
                | R_X86_64_64
                | R_X86_64_32
                | R_X86_64_32S
                | R_X86_64_PC32
                | R_X86_64_PLT32
                | R_X86_64_PC64
        ) {
            return None;
        }
        if old == new {
            continue;
        }
        if old[..8] != new[..8]
            || !((matches!(kind(old), R_X86_64_PC32 | R_X86_64_PLT32)
                && matches!(kind(new), R_X86_64_PC32 | R_X86_64_PLT32))
                || (kind(old) == kind(new)
                    && matches!(
                        kind(old),
                        R_X86_64_64 | R_X86_64_32 | R_X86_64_32S | R_X86_64_PC64
                    )))
        {
            return None;
        }
        let words = std::array::from_fn(|i| {
            u32::from_le_bytes(new[8 + i * 4..12 + i * 4].try_into().expect("fixed record"))
        });
        let mut mask = 0;
        for (i, word) in words.iter().enumerate() {
            if word.to_le_bytes() != old[8 + i * 4..12 + i * 4] {
                mask |= 1 << i;
            }
        }
        changes.push(ScalarChange {
            ordinal: u32::try_from(ordinal).ok()?,
            words,
            mask,
        });
    }
    (!changes.is_empty()).then_some(changes)
}
