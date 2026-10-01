//! Byte order for big-endian ELF targets.
//!
//! bald's parser, layout and writers speak little-endian ELF: the hot paths
//! cast bytes straight into `Pod` records, and teaching each of them a second
//! byte order would put a branch in every one. So byte order is dealt with at
//! the two edges instead. A big-endian input is transcoded into the
//! little-endian tables the parser reads (its section *contents* stay in the
//! target's order, since they are copied to the output), and each writer of a
//! synthesized structure byte-swaps what it wrote once, when the target is
//! big-endian. A little-endian link never calls into this crate.
//!
//! Swapping is an involution, so one routine converts in both directions.
//! The walkers that follow link fields (`vd_next`, `vn_aux`, ...) need to
//! read them before or after the swap, and so take the order the bytes are
//! in *now*.

#![forbid(unsafe_code)]

/// Field widths of one ELF record, in declaration order. A width of 1 is a
/// byte (nothing to swap); `e_ident` is sixteen of them.
pub type Fields = &'static [u8];

/// The record layouts of one ELF class.
pub struct Class {
    pub ehdr: Fields,
    pub phdr: Fields,
    pub shdr: Fields,
    pub sym: Fields,
    pub rel: Fields,
    pub rela: Fields,
    pub dyn_: Fields,
    pub chdr: Fields,
    /// The machine word: a GOT slot, a RELR entry, a `.gnu.hash` bloom word.
    pub word: usize,
}

const IDENT: [u8; 16] = [1; 16];

const fn concat<const N: usize>(head: [u8; 16], tail: &[u8]) -> [u8; N] {
    let mut out = [0; N];
    let mut i = 0;
    while i < 16 {
        out[i] = head[i];
        i += 1;
    }
    while i < N {
        out[i] = tail[i - 16];
        i += 1;
    }
    out
}

const EHDR64: [u8; 29] = concat(IDENT, &[2, 2, 4, 8, 8, 8, 4, 2, 2, 2, 2, 2, 2]);
const EHDR32: [u8; 29] = concat(IDENT, &[2, 2, 4, 4, 4, 4, 4, 2, 2, 2, 2, 2, 2]);

pub const ELF64: Class = Class {
    ehdr: &EHDR64,
    phdr: &[4, 4, 8, 8, 8, 8, 8, 8],
    shdr: &[4, 4, 8, 8, 8, 8, 4, 4, 8, 8],
    sym: &[4, 1, 1, 2, 8, 8],
    rel: &[8, 8],
    rela: &[8, 8, 8],
    dyn_: &[8, 8],
    chdr: &[4, 4, 8, 8],
    word: 8,
};

pub const ELF32: Class = Class {
    ehdr: &EHDR32,
    phdr: &[4; 8],
    shdr: &[4; 10],
    sym: &[4, 4, 4, 1, 1, 2],
    rel: &[4, 4],
    rela: &[4, 4, 4],
    dyn_: &[4, 4],
    chdr: &[4, 4, 4],
    word: 4,
};

impl Class {
    pub const fn of(elf32: bool) -> &'static Class {
        if elf32 { &ELF32 } else { &ELF64 }
    }
}

/// Size in bytes of a record with these fields.
pub const fn record_size(fields: Fields) -> usize {
    let mut size = 0;
    let mut i = 0;
    while i < fields.len() {
        size += fields[i] as usize;
        i += 1;
    }
    size
}

/// Swap every field of one record at the start of `bytes`.
#[inline]
fn swap_fields(bytes: &mut [u8], fields: Fields) {
    let mut at = 0;
    for &width in fields {
        let width = width as usize;
        bytes[at..at + width].reverse();
        at += width;
    }
}

/// Tables at least this large are swapped by every worker at once: the
/// output's symbol and relocation tables run to tens of megabytes in a big
/// link, and one thread walking them is a serial tail on the write.
const PARALLEL_BYTES: usize = 1 << 20;

/// Swap every whole record in `bytes`; a trailing partial record is left
/// alone (a malformed table is the reader's to reject).
pub fn swap_records(bytes: &mut [u8], fields: Fields) {
    use rayon::prelude::*;
    let size = record_size(fields);
    let whole = bytes.len() - bytes.len() % size.max(1);
    let bytes = &mut bytes[..whole];
    // A record of one field width — a relocation, a `.dynamic` entry — is a
    // run of words.
    if let [first, rest @ ..] = fields
        && rest.iter().all(|w| w == first)
    {
        return swap_words(bytes, usize::from(*first));
    }
    // The symbol table is the big one; its fields get straight-line code
    // rather than a walk over the widths.
    let records = |bytes: &mut [u8]| {
        if fields == ELF64.sym {
            for sym in bytes.as_chunks_mut::<24>().0 {
                flip::<4>(&mut sym[..4]);
                flip::<2>(&mut sym[6..8]);
                flip::<8>(&mut sym[8..16]);
                flip::<8>(&mut sym[16..24]);
            }
        } else if fields == ELF32.sym {
            for sym in bytes.as_chunks_mut::<16>().0 {
                flip::<4>(&mut sym[..4]);
                flip::<4>(&mut sym[4..8]);
                flip::<4>(&mut sym[8..12]);
                flip::<2>(&mut sym[14..16]);
            }
        } else {
            for record in bytes.chunks_exact_mut(size) {
                swap_fields(record, fields);
            }
        }
    };
    if bytes.len() >= PARALLEL_BYTES {
        bytes
            .par_chunks_mut(size * (PARALLEL_BYTES / 16 / size).max(1))
            .for_each(records);
    } else {
        records(bytes);
    }
}

/// Reverse one `N`-byte field in place, as a single byte-swap instruction.
#[inline(always)]
fn flip<const N: usize>(field: &mut [u8]) {
    let mut word: [u8; N] = field[..N].try_into().unwrap();
    word.reverse();
    field[..N].copy_from_slice(&word);
}

/// Swap an array of `width`-byte words.
pub fn swap_words(bytes: &mut [u8], width: usize) {
    use rayon::prelude::*;
    fn words<const N: usize>(bytes: &mut [u8]) {
        for word in bytes.as_chunks_mut::<N>().0 {
            flip::<N>(word);
        }
    }
    let run = match width {
        2 => words::<2>,
        4 => words::<4>,
        8 => words::<8>,
        _ if width > 1 => {
            for word in bytes.chunks_exact_mut(width) {
                word.reverse();
            }
            return;
        }
        _ => return,
    };
    if bytes.len() >= PARALLEL_BYTES {
        bytes.par_chunks_mut(PARALLEL_BYTES / 16).for_each(run);
    } else {
        run(bytes);
    }
}

/// Read a `width`-byte unsigned value stored in the given order.
#[inline]
pub fn read(bytes: &[u8], at: usize, width: usize, big: bool) -> Option<u64> {
    let field = bytes.get(at..at.checked_add(width)?)?;
    let mut value = 0u64;
    if big {
        for &byte in field {
            value = (value << 8) | u64::from(byte);
        }
    } else {
        for &byte in field.iter().rev() {
            value = (value << 8) | u64::from(byte);
        }
    }
    Some(value)
}

/// Store the low `width` bytes of `value` in the given order.
#[inline]
pub fn write(bytes: &mut [u8], at: usize, width: usize, big: bool, value: u64) {
    let field = &mut bytes[at..at + width];
    let le = value.to_le_bytes();
    field.copy_from_slice(&le[..width]);
    if big {
        field.reverse();
    }
}

// Fields at the front of `b`, in an order fixed at compile time. The
// relocation writers of a target bald links in both orders are instantiated
// once per order, so the little-endian one is the code it always was.
#[inline(always)]
pub fn get16<const BE: bool>(b: &[u8]) -> u16 {
    let v = [b[0], b[1]];
    if BE {
        u16::from_be_bytes(v)
    } else {
        u16::from_le_bytes(v)
    }
}
#[inline(always)]
pub fn get32<const BE: bool>(b: &[u8]) -> u32 {
    let v = [b[0], b[1], b[2], b[3]];
    if BE {
        u32::from_be_bytes(v)
    } else {
        u32::from_le_bytes(v)
    }
}
#[inline(always)]
pub fn get64<const BE: bool>(b: &[u8]) -> u64 {
    let v: [u8; 8] = b[..8].try_into().unwrap();
    if BE {
        u64::from_be_bytes(v)
    } else {
        u64::from_le_bytes(v)
    }
}
#[inline(always)]
pub fn put16<const BE: bool>(b: &mut [u8], v: u16) {
    b[..2].copy_from_slice(&if BE { v.to_be_bytes() } else { v.to_le_bytes() });
}
#[inline(always)]
pub fn put32<const BE: bool>(b: &mut [u8], v: u32) {
    b[..4].copy_from_slice(&if BE { v.to_be_bytes() } else { v.to_le_bytes() });
}
#[inline(always)]
pub fn put64<const BE: bool>(b: &mut [u8], v: u64) {
    b[..8].copy_from_slice(&if BE { v.to_be_bytes() } else { v.to_le_bytes() });
}

const VERDEF: Fields = &[2, 2, 2, 2, 4, 4, 4];
const VERDAUX: Fields = &[4, 4];
const VERNEED: Fields = &[2, 2, 4, 4, 4];
const VERNAUX: Fields = &[4, 2, 2, 4, 4];

/// Walk a chain of `record`-byte records starting at offset 0. The 4-byte
/// field at `next_at` holds the offset of the following record relative to
/// this one, read in the current order before `swap(bytes, at, big)`
/// converts the record. Bounded by the section size so a cyclic or wild
/// chain stops rather than spins.
fn walk(
    bytes: &mut [u8],
    big: bool,
    record: usize,
    next_at: usize,
    mut swap: impl FnMut(&mut [u8], usize, bool) -> Option<()>,
) {
    let mut at = 0usize;
    for _ in 0..=bytes.len() / record.max(1) {
        if at.checked_add(record).is_none_or(|end| end > bytes.len()) {
            return;
        }
        let Some(next) = read(bytes, at + next_at, 4, big) else {
            return;
        };
        if swap(bytes, at, big).is_none() || next == 0 {
            return;
        }
        let Some(following) = at.checked_add(next as usize) else {
            return;
        };
        at = following;
    }
}

/// `.gnu.version_d`: Verdef records, each with its chain of Verdaux.
pub fn swap_verdef(bytes: &mut [u8], big: bool) {
    walk(bytes, big, 20, 16, |bytes, at, big| {
        let aux = read(bytes, at + 12, 4, big)? as usize;
        let count = read(bytes, at + 6, 2, big)? as usize;
        swap_fields(&mut bytes[at..], VERDEF);
        let mut aux_at = at.checked_add(aux)?;
        for _ in 0..count {
            if aux_at.checked_add(8)? > bytes.len() {
                break;
            }
            let next = read(bytes, aux_at + 4, 4, big)? as usize;
            swap_fields(&mut bytes[aux_at..], VERDAUX);
            if next == 0 {
                break;
            }
            aux_at = aux_at.checked_add(next)?;
        }
        Some(())
    });
}

/// `.gnu.version_r`: Verneed records, each with its chain of Vernaux.
pub fn swap_verneed(bytes: &mut [u8], big: bool) {
    walk(bytes, big, 16, 12, |bytes, at, big| {
        let count = read(bytes, at + 2, 2, big)? as usize;
        let aux = read(bytes, at + 8, 4, big)? as usize;
        swap_fields(&mut bytes[at..], VERNEED);
        let mut aux_at = at.checked_add(aux)?;
        for _ in 0..count {
            if aux_at.checked_add(16)? > bytes.len() {
                break;
            }
            let next = read(bytes, aux_at + 12, 4, big)? as usize;
            swap_fields(&mut bytes[aux_at..], VERNAUX);
            if next == 0 {
                break;
            }
            aux_at = aux_at.checked_add(next)?;
        }
        Some(())
    });
}

/// `.gnu.hash`: four header words, `bloom_size` class-sized bloom words,
/// then 32-bit buckets and chains to the end.
pub fn swap_gnu_hash(bytes: &mut [u8], class: &Class, big: bool) {
    let Some(bloom) = read(bytes, 8, 4, big) else {
        return;
    };
    let head = bytes.len().min(16);
    swap_words(&mut bytes[..head], 4);
    let bloom_end = (bloom as usize)
        .saturating_mul(class.word)
        .saturating_add(16)
        .min(bytes.len());
    if bloom_end > 16 {
        swap_words(&mut bytes[16..bloom_end], class.word);
        swap_words(&mut bytes[bloom_end..], 4);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn records_swap_field_by_field_and_back() {
        let mut sym = [0u8; 24];
        sym[..4].copy_from_slice(&0x0102_0304u32.to_be_bytes());
        sym[4] = 0x12;
        sym[6..8].copy_from_slice(&7u16.to_be_bytes());
        sym[8..16].copy_from_slice(&0x1122_3344_5566_7788u64.to_be_bytes());
        let original = sym;
        swap_records(&mut sym, ELF64.sym);
        assert_eq!(
            u32::from_le_bytes(sym[..4].try_into().unwrap()),
            0x0102_0304
        );
        assert_eq!(sym[4], 0x12);
        assert_eq!(u16::from_le_bytes(sym[6..8].try_into().unwrap()), 7);
        assert_eq!(
            u64::from_le_bytes(sym[8..16].try_into().unwrap()),
            0x1122_3344_5566_7788
        );
        swap_records(&mut sym, ELF64.sym);
        assert_eq!(sym, original);
        assert_eq!(record_size(ELF64.ehdr), 64);
        assert_eq!(record_size(ELF32.ehdr), 52);
        assert_eq!(record_size(ELF64.shdr), 64);
        assert_eq!(record_size(ELF32.shdr), 40);
        assert_eq!(record_size(ELF64.phdr), 56);
        assert_eq!(record_size(ELF32.phdr), 32);
    }

    #[test]
    fn fast_and_parallel_swaps_match_the_field_walk() {
        // Big enough for the parallel path, with a trailing partial record.
        let bytes: Vec<u8> = (0..3 * PARALLEL_BYTES + 5)
            .map(|i| (i * 7 + i / 251) as u8)
            .collect();
        for class in [&ELF64, &ELF32] {
            for fields in [class.sym, class.rela, class.rel, class.dyn_, class.shdr] {
                let size = record_size(fields);
                let mut expected = bytes.clone();
                for record in expected.chunks_exact_mut(size) {
                    swap_fields(record, fields);
                }
                for len in [bytes.len(), 100 * size + 3] {
                    let mut got = bytes[..len].to_vec();
                    swap_records(&mut got, fields);
                    let whole = len - len % size;
                    assert_eq!(got[..whole], expected[..whole], "{fields:?}");
                    assert_eq!(got[whole..], bytes[whole..len], "{fields:?}");
                }
            }
        }
    }

    #[test]
    fn version_chains_convert_in_either_direction() {
        // One Verneed with two Vernaux, as a loader would read it.
        let mut le = vec![0u8; 16 + 32];
        le[0..2].copy_from_slice(&1u16.to_le_bytes());
        le[2..4].copy_from_slice(&2u16.to_le_bytes());
        le[4..8].copy_from_slice(&0x55u32.to_le_bytes());
        le[8..12].copy_from_slice(&16u32.to_le_bytes());
        for (i, next) in [(16usize, 16u32), (32, 0)] {
            le[i..i + 4].copy_from_slice(&0xabcd_0000u32.to_le_bytes());
            le[i + 6..i + 8].copy_from_slice(&3u16.to_le_bytes());
            le[i + 12..i + 16].copy_from_slice(&next.to_le_bytes());
        }
        let mut be = le.clone();
        swap_verneed(&mut be, false);
        assert_eq!(&be[8..12], &16u32.to_be_bytes());
        assert_eq!(&be[38..40], &3u16.to_be_bytes());
        swap_verneed(&mut be, true);
        assert_eq!(be, le);
    }

    #[test]
    fn values_read_and_write_in_both_orders() {
        let mut bytes = [0u8; 8];
        write(&mut bytes, 2, 4, true, 0x0102_0304);
        assert_eq!(bytes, [0, 0, 1, 2, 3, 4, 0, 0]);
        assert_eq!(read(&bytes, 2, 4, true), Some(0x0102_0304));
        assert_eq!(read(&bytes, 2, 4, false), Some(0x0403_0201));
        assert_eq!(read(&bytes, 6, 4, false), None);
    }
}
