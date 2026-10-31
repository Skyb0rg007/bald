//! Optional cache proofs for regular, uniform, four- or eight-byte relocation windows.
#![forbid(unsafe_code)]
mod record;
use bald_binary_read::{read_u32_le as u32_at, read_u64_le as u64_at};
use bald_elf_types::{Arch, SHF_ALLOC, SHF_COMPRESSED, SHF_EXECINSTR, SHF_MERGE};
use bald_input_patch_spans::union::RegularWindows;

const ENTRY: usize = 64;
const LIMIT: usize = 64;
const MIN_WINDOWS: usize = 64;
const MAGIC: &[u8; 8] = b"BWIN001\0";
const MAGIC_FOUR: &[u8; 8] = b"BWIN002\0";
const SIZE_FLAG: u32 = 1 << 31;
const WIDTH4_FLAG: u32 = 1 << 30;

/// Inputs of the original complete fingerprint, before its cache is published.
pub struct ProofInput<'a> {
    pub section: usize,
    pub arch: Arch,
    pub flags: u64,
    pub body: &'a [u8],
    pub records: &'a [u8],
    pub windows: &'a [(usize, usize)],
    pub winhash: u64,
}

/// The original window hash, with the exact union that was hashed to obtain it.
pub struct ReusedWindows {
    pub windows: RegularWindows,
    pub winhash: u64,
    /// Digest of the complete current RELA table, verified by this probe.
    pub table_hash: u128,
    pub size_relocations: bool,
}

/// The enclosing cache digest must be verified before these cached proofs are used.
/// `split` validates structure; it does not authenticate an arbitrary blob.
#[derive(Clone, Copy, Default)]
pub struct WindowProofs<'a> {
    entries: &'a [u8],
}

impl<'a> WindowProofs<'a> {
    /// Split a flagged blob at the proof suffix, validating every descriptor.
    /// The caller handles the header's presence bit; unflagged legacy bytes
    /// must never be interpreted as a suffix, even if their tail resembles one.
    pub fn split(blob: &'a [u8], sections: usize) -> Option<(&'a [u8], Self)> {
        let footer = blob.len().checked_sub(16)?;
        let magic = blob.get(footer + 8..)?;
        if magic != MAGIC && magic != MAGIC_FOUR {
            return None;
        }
        let len = usize::try_from(u64_at(blob, footer)?).ok()?;
        if len == 0 || !len.is_multiple_of(ENTRY) || len / ENTRY > LIMIT {
            return None;
        }
        let start = footer.checked_sub(len)?;
        let entries = blob.get(start..footer)?;
        let mut previous = None;
        for bytes in entries.as_chunks::<ENTRY>().0 {
            let section = u32_at(bytes, 0)? as usize;
            if section >= sections || previous.is_some_and(|prev| section <= prev) {
                return None;
            }
            previous = Some(section);
            let descriptor = Descriptor::read(bytes)?;
            if descriptor.width == 4 && magic != MAGIC_FOUR {
                return None;
            }
        }
        Some((&blob[..start], Self { entries }))
    }

    /// Raw table equality and protected-byte equality prove the original hash.
    /// This never substitutes a mutable hash later refreshed in the patch blob.
    pub fn probe(
        &self,
        section: usize,
        arch: Arch,
        flags: u64,
        body: &[u8],
        records: &[u8],
    ) -> Option<ReusedWindows> {
        if arch != Arch::X86_64 {
            return None;
        }
        let key = u32::try_from(section).ok()?;
        let entries = self.entries.as_chunks::<ENTRY>().0;
        let index = entries
            .binary_search_by_key(&key, |bytes| u32_at(bytes, 0).unwrap_or(u32::MAX))
            .ok()?;
        let bytes = &entries[index];
        let descriptor = Descriptor::read(bytes)?;
        if flags != descriptor.flags
            || body.len() != descriptor.len
            || records.len() != descriptor.table_len
        {
            return None;
        }
        // Refuse a changed tail before hashing the table or scanning the prefix.
        let last = descriptor.first + (descriptor.count - 1) * descriptor.stride;
        let tail = if descriptor.width == 4 {
            word::<4>(body, last)
        } else {
            word::<8>(body, last)
        };
        if tail? != descriptor.value
            || twox_hash::XxHash3_128::oneshot(records) != descriptor.table_hash
        {
            return None;
        }
        let same = if descriptor.width == 4 {
            prefix_matches::<4>(&descriptor, body)
        } else {
            prefix_matches::<8>(&descriptor, body)
        };
        if !same {
            return None;
        }
        Some(ReusedWindows {
            windows: RegularWindows::with_width(
                descriptor.first,
                descriptor.stride,
                descriptor.count,
                descriptor.width,
                body.len(),
            )?,
            winhash: descriptor.winhash,
            table_hash: descriptor.table_hash,
            size_relocations: descriptor.size_relocations,
        })
    }
}

struct Descriptor {
    len: usize,
    first: usize,
    stride: usize,
    count: usize,
    width: usize,
    table_len: usize,
    value: u64,
    winhash: u64,
    table_hash: u128,
    flags: u64,
    size_relocations: bool,
}

impl Descriptor {
    fn read(bytes: &[u8; ENTRY]) -> Option<Self> {
        let len = u32_at(bytes, 4)? as usize;
        let first = u32_at(bytes, 8)? as usize;
        let stride = u32_at(bytes, 12)? as usize;
        let tagged_count = u32_at(bytes, 16)?;
        let count = (tagged_count & !(SIZE_FLAG | WIDTH4_FLAG)) as usize;
        let width = if tagged_count & WIDTH4_FLAG == 0 {
            8
        } else {
            4
        };
        let value = u64_at(bytes, 24)?;
        let table_len = u32_at(bytes, 20)? as usize;
        let flags = u64_at(bytes, 56)?;
        if count < MIN_WINDOWS
            || stride <= width
            || (width == 4 && value > u64::from(u32::MAX))
            || !table_len.is_multiple_of(24)
            || count > table_len / 24
            || flags & (SHF_ALLOC | SHF_EXECINSTR | SHF_COMPRESSED | SHF_MERGE) != SHF_ALLOC
            || first
                .checked_add(stride.checked_mul(count.checked_sub(1)?)?)?
                .checked_add(width)?
                > len
        {
            return None;
        }
        Some(Self {
            len,
            first,
            stride,
            count,
            width,
            table_len,
            flags,
            value,
            winhash: u64_at(bytes, 32)?,
            table_hash: u128::from_le_bytes(bytes[40..56].try_into().ok()?),
            size_relocations: tagged_count & SIZE_FLAG != 0,
        })
    }
}

#[inline]
fn word<const WIDTH: usize>(body: &[u8], at: usize) -> Option<u64> {
    match WIDTH {
        4 => u32_at(body, at).map(u64::from),
        8 => u64_at(body, at),
        _ => None,
    }
}

#[inline]
fn prefix_matches<const WIDTH: usize>(descriptor: &Descriptor, body: &[u8]) -> bool {
    (0..descriptor.count - 1).all(|i| {
        word::<WIDTH>(body, descriptor.first + i * descriptor.stride) == Some(descriptor.value)
    })
}

/// Finish a bounded sequence of descriptors; empty proof sets have no suffix.
pub fn finish(mut entries: Vec<u8>) -> Vec<u8> {
    if !entries.is_empty() {
        let four = entries
            .as_chunks::<ENTRY>()
            .0
            .iter()
            .any(|bytes| u32_at(bytes, 16).is_some_and(|count| count & WIDTH4_FLAG != 0));
        entries.extend_from_slice(&(entries.len() as u64).to_le_bytes());
        entries.extend_from_slice(if four { MAGIC_FOUR } else { MAGIC });
    }
    entries
}

/// Recording uses the original fingerprint's completely checked union.
pub fn record(entries: &mut Vec<u8>, input: ProofInput<'_>) {
    if let Some(bytes) = record::encode(entries.len() / ENTRY, input) {
        entries.extend_from_slice(&bytes);
    }
}
