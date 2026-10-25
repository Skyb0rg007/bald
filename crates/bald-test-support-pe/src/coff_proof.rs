//! Parsed COFF input and independently supplied immutable section roles.
use bald_coff_types::{IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES};
use bald_pe_comdat::Comdat;
use bald_pe_write_types::InputSectionId;

pub fn bytes(depth: usize, mode: &str, machine: u16) -> Vec<u8> {
    let symbol_at = 20 + (depth + 1) * 40 + 8;
    let mut bytes = vec![0; symbol_at + 36 + 4];
    bytes[..2].copy_from_slice(&machine.to_le_bytes());
    bytes[2..4].copy_from_slice(&((depth + 1) as u16).to_le_bytes());
    bytes[8..12].copy_from_slice(&(symbol_at as u32).to_le_bytes());
    bytes[12..16].copy_from_slice(&2u32.to_le_bytes());
    for i in 0..=depth {
        let row = &mut bytes[20 + i * 40..20 + (i + 1) * 40];
        let name = if mode == "unwind" {
            b".pdata"
        } else {
            b".text0"
        };
        row[..6].copy_from_slice(name);
        row[16..20].copy_from_slice(&8u32.to_le_bytes());
        row[20..24].copy_from_slice(&((symbol_at - 8) as u32).to_le_bytes());
        row[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());
    }
    bytes[symbol_at - 8] = 1;
    for (i, (name, class, section)) in [
        (b"private0", 3, 1i16),
        (b"public00", 2, if mode == "unshared" { 0 } else { 1 }),
    ]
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

pub fn roles(depth: usize, mode: &str) -> Vec<Option<Comdat<'static>>> {
    let mut roles: Vec<_> = (0..depth)
        .map(|i| {
            Some(Comdat::Associative {
                parent: InputSectionId::from_usize_unchecked(i + 1),
            })
        })
        .collect();
    roles.push(match mode {
        "plain" => None,
        "cycle" => Some(Comdat::Associative {
            parent: InputSectionId::from_u32(0),
        }),
        _ => Some(Comdat::Leader {
            key: b"leader",
            selection: if mode == "nodup" {
                IMAGE_COMDAT_SELECT_NODUPLICATES
            } else {
                IMAGE_COMDAT_SELECT_ANY
            },
        }),
    });
    roles
}
