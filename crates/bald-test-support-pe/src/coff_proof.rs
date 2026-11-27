//! Parsed COFF input and independently supplied immutable section roles.
use bald_coff_types::{IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES};
use bald_pe_comdat::Comdat;
use bald_pe_write_types::InputSectionId;

/// The shape of the object `bytes` and `roles` describe.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ProofMode {
    /// A chain of associative sections under a leader.
    Code,
    /// As `Code`, with the public symbol undefined.
    Unshared,
    /// As `Code`, with a no-duplicates leader.
    NoDup,
    /// No leader: the last section is plain.
    Plain,
    /// As `Code`, with `.pdata` sections.
    Unwind,
    /// The last section is associative to the first.
    Cycle,
}

impl ProofMode {
    pub const ALL: [Self; 6] = [Self::Code, Self::Unshared, Self::NoDup, Self::Plain, Self::Unwind, Self::Cycle];
}

pub fn bytes(depth: usize, mode: ProofMode, machine: u16) -> Vec<u8> {
    let symbol_at = 20 + (depth + 1) * 40 + 8;
    let mut bytes = vec![0; symbol_at + 36 + 4];
    bytes[..2].copy_from_slice(&machine.to_le_bytes());
    bytes[2..4].copy_from_slice(&((depth + 1) as u16).to_le_bytes());
    bytes[8..12].copy_from_slice(&(symbol_at as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&2u32.to_le_bytes());
    for i in 0..=depth {
        let row = &mut bytes[20 + i * 40..20 + (i + 1) * 40];
        let name = if mode == ProofMode::Unwind { b".pdata" } else { b".text0" };
        row[..6].copy_from_slice(name);
        row[16..20].copy_from_slice(&8u32.to_le_bytes());
        row[20..24].copy_from_slice(&((symbol_at - 8) as u32).to_le_bytes());
        row[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    }
    bytes[symbol_at - 8] = 1;
    for (i, (name, class, section)) in
        [(b"private0", 3, 1i16), (b"public00", 2, if mode == ProofMode::Unshared { 0 } else { 1 })]
            .into_iter()
            .enumerate()
    {
        let row = &mut bytes[symbol_at + i * 18..symbol_at + (i + 1) * 18];
        row[..8].copy_from_slice(name);
        row[12..14].copy_from_slice(&section.to_le_bytes());
        row[16] = class;
    }
    bytes[symbol_at + 36..].copy_from_slice(&4u32.to_le_bytes());
    bytes
}

pub fn roles(depth: usize, mode: ProofMode) -> Vec<Option<Comdat<'static>>> {
    let mut roles: Vec<_> =
        (0..depth).map(|i| Some(Comdat::Associative { parent: InputSectionId::from_usize_unchecked(i + 1) })).collect();
    roles.push(match mode {
        ProofMode::Plain => None,
        ProofMode::Cycle => Some(Comdat::Associative { parent: InputSectionId::from_u32(0) }),
        ProofMode::Code | ProofMode::Unshared | ProofMode::NoDup | ProofMode::Unwind => Some(Comdat::Leader {
            key: b"leader",
            selection: if mode == ProofMode::NoDup {
                IMAGE_COMDAT_SELECT_NODUPLICATES
            } else {
                IMAGE_COMDAT_SELECT_ANY
            },
        }),
    });
    roles
}
