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
        Self { address, load_address, size }
    }
}
const _: [(); 24] = [(); std::mem::size_of::<SectionSnapshot>()];

/// The always-made sections of `arch` (GNU ld 2.42's x86 backends).
#[expect(clippy::wildcard_enum_match_arm)]
pub fn made_sections(arch: bald_elf_types::Arch) -> &'static [(&'static [u8], u64)] {
    match arch {
        bald_elf_types::Arch::X86_64 => {
            &[(b".got", 8), (b".got.plt", 8), (b".igot.plt", 8), (b".iplt", 1), (b".rela.dyn", 8)]
        }
        bald_elf_types::Arch::X86 => {
            &[(b".got", 4), (b".got.plt", 4), (b".igot.plt", 4), (b".iplt", 1), (b".rel.dyn", 4)]
        }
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
    pub explicit_lma: bool,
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

/// What GNU ld consults to give a section without `AT` a load address.
#[derive(Default)]
pub struct LoadTracking {
    /// Per run-time region (slot 0 for none): the address and load address
    /// of the last section placed there without a load region.
    pub last: Vec<Option<(u64, u64)>>,
    /// End of the last section without a load region, for overlay chaining.
    pub last_end: Vec<Option<u64>>,
    pub assigned: Vec<Option<usize>>,
    /// TLS NOBITS extent independent of the image location counter.
    pub tls_bss_end: u64,
    /// Last loaded INSERT output's u32 ID and whether its LMA resets.
    pub recent: Vec<Option<(u32, bool)>>,
    lld_insert: bool,
    /// The previous output section's run-time and load regions.
    pub previous: Option<(Option<usize>, Option<usize>)>,
    /// Permissions of the preceding nonempty allocated output. LLD starts a
    /// new implicit LOAD at permission changes, including within one AT> region.
    pub previous_permissions: Option<u32>,
}

impl LoadTracking {
    pub fn record(&mut self, section: usize, region: Option<usize>, output: &bald_layout_merge_types::OutputSection) {
        if output.size != 0 && output.flags & bald_elf_types::SHF_ALLOC != 0 {
            self.previous_permissions = Some(output.perm());
        }
        if self.last.len() != 1 {
            self.assigned.resize(self.assigned.len().max(section + 1), None);
            self.assigned[section] = region;
        }
        if self.lld_insert
            && output.size != 0
            && output.flags & bald_elf_types::SHF_ALLOC != 0
            && !(output.is_nobits() && output.flags & bald_elf_types::SHF_TLS != 0)
        {
            self.recent.resize(self.last.len(), None);
            let section = u32::try_from(section).expect("output section IDs fit u32");
            self.recent[region.map_or(0, |index| index + 1)] =
                Some((section, self.previous.is_some_and(|(_, load)| load.is_some())));
        }
    }
    pub fn new(regions: usize, lld_insert: bool) -> Self {
        Self {
            last: vec![None; regions + 1],
            last_end: vec![None; regions + 1],
            previous: None,
            previous_permissions: None,
            assigned: Vec::new(),
            tls_bss_end: 0,
            recent: Vec::new(),
            lld_insert,
        }
    }
}
