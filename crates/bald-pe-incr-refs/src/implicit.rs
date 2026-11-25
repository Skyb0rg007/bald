//! Assembler-resolved PC captures cannot use a retained entry thunk.
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_FILE_MACHINE_I386};

/// What a code section computes of its own addresses without a relocation.
pub enum Captures {
    /// Anything: it may read where it runs and compute from that.
    Any,
    /// Only these offsets in the section, which its RIP-relative `lea`s name.
    At(Vec<usize>),
}
impl Captures {
    /// Whether the code may name `offset` (an entry about to move behind a
    /// retained thunk) by its new address rather than the thunk's.
    pub fn names(&self, offset: usize) -> bool {
        match self {
            Captures::Any => true,
            Captures::At(targets) => targets.binary_search(&offset).is_ok(),
        }
    }
}

/// A section's implicit addresses. Compiled x86-64 code names only what
/// its unrelocated RIP-relative `lea`s compute, so a moved entry keeps a
/// thunk unless one names that entry itself. Scanning its bytes for the
/// patterns `addresses` matches instead finds a call or `lea` in nearly
/// every large unoptimized section (they are not decoded), so every moved
/// function would need its callers patched. Other code keeps that rule.
pub fn captures(object: &CoffObject<'_>, section: usize) -> Captures {
    if object.header.machine == IMAGE_FILE_MACHINE_AMD64 && object.compiled() {
        let bytes = object.section_data(&object.sections[section]);
        let relocated = bald_code_addresses::relocation_sites(
            object.relocs(section).filter(|r| r.rtype != 0).map(|r| r.virtual_address as usize),
        );
        return match bald_code_addresses::x86_64_references(bytes, true, relocated) {
            Some(mut targets) => {
                targets.sort_unstable();
                targets.dedup();
                Captures::At(targets)
            }
            None => Captures::Any,
        };
    }
    if addresses(object, section) { Captures::Any } else { Captures::At(Vec::new()) }
}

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
        bald_code_addresses::x86(bytes, object.header.machine != IMAGE_FILE_MACHINE_I386, relocated)
    }
}
