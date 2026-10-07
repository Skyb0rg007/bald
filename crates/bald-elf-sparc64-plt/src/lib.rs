//! The geometry of SPARC V9's `.plt`: small entries up to the 1 MiB reach of
//! a branch to the loader's resolver, then blocks of large ones. Layout
//! sizes the section and finds entries with it, apart from the rest of
//! `bald_elf_sparc64`, so the crates that hold every target's PLT do not
//! rebuild for an edit to SPARC's relocations.

/// `.plt` opens with four 32-byte entries the loader fills with its lazy
/// resolver (`.PLT0`, `.PLT1`, ...): the linker leaves them zero.
pub const PLT_HEADER_SIZE: u64 = 128;
/// A small PLT entry: `sethi (. - .PLT0), %g1; ba,a %xcc, .PLT1` and six
/// `nop`s the loader overwrites with a jump to the bound target.
pub const PLT_ENTRY_SIZE: u64 = 32;
/// How many small entries fit before `.plt` passes the 1 MiB reach of their
/// branch to `.PLT1`; later ones are large.
pub const NUM_SMALL_PLT: u64 = (0x10_0000 - PLT_HEADER_SIZE) / PLT_ENTRY_SIZE;
/// Large entries come in blocks of this many 24-byte stubs followed by as
/// many 8-byte data words, so a stub reaches its word with a 13-bit `ldx`.
const LARGE_BLOCK: u64 = 160;

/// Bytes of `.plt` for `count` entries. A block of large entries takes 32
/// bytes per entry too, so the formula does not change past the split.
pub const fn plt_size(count: u64) -> u64 {
    PLT_HEADER_SIZE + count * PLT_ENTRY_SIZE
}

/// Offset in `.plt` of entry `index`'s code: what its canonical address and
/// its lazy `JMP_SLOT` name.
pub const fn plt_entry_offset(index: u64) -> u64 {
    if index < NUM_SMALL_PLT {
        return PLT_HEADER_SIZE + index * PLT_ENTRY_SIZE;
    }
    let i = index - NUM_SMALL_PLT;
    0x10_0000 + (i / LARGE_BLOCK) * LARGE_BLOCK * 32 + (i % LARGE_BLOCK) * 24
}

/// Offset in `.plt` of large entry `index`'s data word, in a `.plt` of
/// `count` entries (the last block may be short, which moves its words).
pub const fn plt_data_offset(index: u64, count: u64) -> u64 {
    let i = index - NUM_SMALL_PLT;
    let block = i / LARGE_BLOCK;
    let rest = count - NUM_SMALL_PLT - block * LARGE_BLOCK;
    let stubs = if rest < LARGE_BLOCK {
        rest
    } else {
        LARGE_BLOCK
    };
    0x10_0000 + block * LARGE_BLOCK * 32 + stubs * 24 + (i % LARGE_BLOCK) * 8
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plt_split_and_blocks() {
        assert_eq!(NUM_SMALL_PLT, 32764);
        assert_eq!(plt_entry_offset(0), 128);
        assert_eq!(plt_entry_offset(NUM_SMALL_PLT - 1), 0x10_0000 - 32);
        assert_eq!(plt_entry_offset(NUM_SMALL_PLT), 0x10_0000);
        assert_eq!(plt_entry_offset(NUM_SMALL_PLT + 161), 0x10_0000 + 5120 + 24);
        // A full block: 160 stubs, then their words.
        let count = NUM_SMALL_PLT + 200;
        assert_eq!(plt_data_offset(NUM_SMALL_PLT, count), 0x10_0000 + 160 * 24);
        // The short last block of 40.
        assert_eq!(
            plt_data_offset(NUM_SMALL_PLT + 161, count),
            0x10_0000 + 5120 + 40 * 24 + 8
        );
        assert_eq!(plt_size(count), 0x10_0000 + 200 * 32);
        // The ldx reach: the first stub of a full block to its word.
        let reach = plt_data_offset(NUM_SMALL_PLT, count) - (0x10_0000 + 4);
        assert!(reach < 0x1000);
    }
}
