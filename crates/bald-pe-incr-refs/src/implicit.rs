//! Assembler-resolved PC captures cannot use a retained entry thunk.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386};

/// Conservative instruction patterns, consulted only when code would move
/// behind a public entry. Relocated operands name the retained entry normally.
pub fn addresses(object: &CoffObject<'_>, section: usize) -> bool {
    let bytes = object.section_data(&object.sections[section]);
    let relocated = bald_code_addresses::relocation_sites(
        object
            .relocs(section)
            // ABSOLUTE is a no-op in every supported COFF machine, so it
            // cannot prove that the linker rewrote a PC-capturing operand.
            .filter(|r| r.rtype != 0)
            .map(|r| r.virtual_address as usize),
    );
    if object.header.machine == IMAGE_FILE_MACHINE_ARM64 {
        bald_code_addresses::arm64(bytes, relocated)
    } else {
        bald_code_addresses::x86(
            bytes,
            object.header.machine != IMAGE_FILE_MACHINE_I386,
            relocated,
        )
    }
}
