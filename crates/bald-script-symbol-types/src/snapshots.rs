//! Convergence snapshots and immutable backend-section measurements.
/// One output section's addresses from the previous convergence pass.
#[repr(C)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct SectionSnapshot {
    pub address: u64,
    pub load_address: u64,
    pub size: u64,
}
impl SectionSnapshot {
    pub const fn new(address: u64, load_address: u64, size: u64) -> Self {
        Self {
            address,
            load_address,
            size,
        }
    }
}
const _: [(); 24] = [(); std::mem::size_of::<SectionSnapshot>()];

/// The always-made sections of `arch` (GNU ld 2.42's x86 backends).
#[expect(clippy::wildcard_enum_match_arm)]
pub fn made_sections(arch: bald_elf_types::Arch) -> &'static [(&'static [u8], u64)] {
    match arch {
        bald_elf_types::Arch::X86_64 => &[
            (b".got", 8),
            (b".got.plt", 8),
            (b".igot.plt", 8),
            (b".iplt", 1),
            (b".rela.dyn", 8),
        ],
        bald_elf_types::Arch::X86 => &[
            (b".got", 4),
            (b".got.plt", 4),
            (b".igot.plt", 4),
            (b".iplt", 1),
            (b".rel.dyn", 4),
        ],
        _ => &[],
    }
}

/// A `MEMORY` region while the walk is spending it.
pub struct Region {
    pub name: bald_script_name::Name,
    pub origin: u64,
    pub length: u64,
    /// Next free address; overflow is a placement error.
    pub cursor: u64,
}

/// section_for_dot uses the previous allocated section, or the next after a
/// dot assignment prepares its address; symbols past _end are excluded.
#[derive(Default)]
pub struct Overlay {
    /// An orphan interrupted consecutive members without ending their group.
    pub interrupted: bool,
    pub group: Option<u32>,
    pub vma: u64,
    pub lma: u64,
    pub end: u64,
}
impl Overlay {
    pub fn continuation_lma(&self, address: u64, gnu_relocatable: bool) -> u64 {
        if gnu_relocatable { address } else { self.lma }
    }
}
