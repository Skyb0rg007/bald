//! lld-link classifies definition-file DATA from the image, independently
//! of the DATA attribute used when generating its import library.
use bald_pe_write_types::ExportSymbol;

pub fn definition_file(exports: &[ExportSymbol], image: &[u8]) -> Vec<u8> {
    let word = |at: usize| image.get(at..at + 4).map(|b| u32::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
    let pe = word(0x3c) as usize;
    let half = |at: usize| image.get(at..at + 2).map(|b| u16::from_le_bytes(b.try_into().unwrap())).unwrap_or(0);
    let sections = pe + 24 + usize::from(half(pe + 20));
    let count = usize::from(half(pe + 6));
    let section_at = |rva: u32| {
        (0..count)
            .map(|i| sections + i * 40)
            .find(|&at| rva >= word(at + 12) && rva - word(at + 12) < word(at + 8).max(word(at + 16)))
    };
    let file_at = |rva: u32| section_at(rva).map(|at| (word(at + 20) + rva - word(at + 12)) as usize);
    let directories = pe + 24 + if half(pe + 24) == 0x20b { 112 } else { 96 };
    let directory = file_at(word(directories));
    let mut classified = exports.to_vec();
    if let Some(directory) = directory {
        let base = word(directory + 16);
        if let Some(table) = file_at(word(directory + 28)) {
            for export in &mut classified {
                // A forwarder's RVA names its string in `.edata`, not data.
                export.is_data = export.forwarder.is_none()
                    && u32::from(export.ordinal).checked_sub(base).is_some_and(|index| {
                        let rva = word(table + index as usize * 4);
                        section_at(rva).is_some_and(|at| word(at + 36) & 0x20000000 == 0)
                    });
            }
        }
    }
    super::lld_link_definition_file(&classified)
}
