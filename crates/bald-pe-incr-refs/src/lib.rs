//! Input proofs for PE incremental placement and relocation.
#![forbid(unsafe_code)]

mod exception;
pub mod implicit;
pub mod policy;

use bald_binary_read::{read_u32_le, read_u64_le};
use bald_coff_types::{
    IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ABSOLUTE, IMAGE_REL_AMD64_ADDR64,
    IMAGE_REL_AMD64_SECTION, IMAGE_REL_ARM64_ABSOLUTE, IMAGE_REL_ARM64_ADDR32,
    IMAGE_REL_ARM64_ADDR32NB, IMAGE_REL_ARM64_ADDR64, IMAGE_REL_ARM64_BRANCH14,
    IMAGE_REL_ARM64_BRANCH19, IMAGE_REL_ARM64_BRANCH26, IMAGE_REL_ARM64_PAGEBASE_REL21,
    IMAGE_REL_ARM64_PAGEOFFSET_12A, IMAGE_REL_ARM64_PAGEOFFSET_12L, IMAGE_REL_ARM64_REL21,
    IMAGE_REL_ARM64_REL32, IMAGE_REL_ARM64_SECREL, IMAGE_REL_ARM64_SECREL_HIGH12A,
    IMAGE_REL_ARM64_SECREL_LOW12A, IMAGE_REL_ARM64_SECREL_LOW12L, IMAGE_REL_ARM64_SECTION, Reloc,
};

/// Optional proofs collected by the full image's existing relocation pass.
#[derive(Clone, Copy)]
pub struct RelocationOptions<'a> {
    pub reuse: Option<&'a bald_relink_reuse::Session>,
    pub machine: u16,
    pub mingw: bool,
    /// GNU ld's personality (not lld-link's or ld.lld's MinGW driver's),
    /// which refuses a field out of reach instead of truncating it.
    pub gnu: bool,
    pub image_base: u64,
    pub data_crcs: Option<&'a bald_pe_write_prepare::data_crcs::DataCrcs>,
    pub interiors: Option<&'a InteriorTargets>,
}

/// Targets whose addresses cannot follow an entry thunk. Own private
/// labels in rewritten contributions can move; a retained COMDAT cannot.
pub struct InteriorTargets {
    targets: std::sync::Mutex<CodeReferences>,
    retained: Vec<std::sync::Mutex<Vec<u64>>>,
    data: Vec<std::sync::atomic::AtomicBool>,
}

impl InteriorTargets {
    pub fn new(objects: usize) -> Self {
        Self {
            targets: Default::default(),
            retained: (0..objects).map(|_| Default::default()).collect(),
            data: (0..objects).map(|_| Default::default()).collect(),
        }
    }

    pub fn into_targets(self) -> CodeReferences {
        let mut targets = self.targets.into_inner().unwrap();
        for object in self.retained {
            targets.retained.extend(object.into_inner().unwrap());
        }
        targets.data_objects = self
            .data
            .into_iter()
            .enumerate()
            .filter_map(|(oi, flag)| flag.into_inner().then_some(oi as u64))
            .collect();
        targets.normalize();
        targets
    }
}

impl<'a> RelocationOptions<'a> {
    pub fn proof<'s>(
        &self,
        object: &'s bald_coff::CoffObject<'_>,
        oi: usize,
        si: usize,
        roles: &'s [Option<bald_pe_comdat::Comdat<'s>>],
    ) -> Option<SectionProof<'a, 's>> {
        Some(SectionProof {
            targets: self.interiors?,
            machine: self.machine,
            source: object.section_data(&object.sections[si]),
            symbols: &object.symbols,
            roles,
            oi,
            si,
            unwind: unwind(object.section_name_at(si)),
            shared: None,
        })
    }
}

pub struct SectionProof<'a, 's> {
    targets: &'a InteriorTargets,
    machine: u16,
    source: &'s [u8],
    symbols: &'s [bald_coff_types::Symbol],
    roles: &'s [Option<bald_pe_comdat::Comdat<'s>>],
    oi: usize,
    si: usize,
    unwind: bool,
    shared: Option<bool>,
}

impl SectionProof<'_, '_> {
    pub fn record(&mut self, relocation: Reloc, local: u64, target: u64, code: bool) {
        if !is_address(self.machine, relocation.rtype) {
            return;
        }
        let own = local != bald_pe_write_plan::NO_RVA;
        if own && self.unwind {
            return;
        }
        let private = own
            && self.symbols[relocation.symbol.index()].storage_class
                != bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL;
        if private {
            // One data dependency proves the object must not retain a shared
            // contribution. Avoid recording every relocation to the same pool.
            if !code && self.targets.data[self.oi].load(std::sync::atomic::Ordering::Relaxed) {
                return;
            }
            let shared = self.shared.get_or_insert_with(|| {
                // Both eligibility and classification are immutable for this section.
                // Leader classification already proves an external definition;
                // only associative sections need a symbol-table search.
                shareable(self.roles, self.si)
                    && (matches!(
                        self.roles[self.si],
                        Some(bald_pe_comdat::Comdat::Leader { .. })
                    ) || self.symbols.iter().any(|symbol| {
                        symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                            && symbol.section_number > 0
                            && symbol.section_number as usize - 1 == self.si
                    }))
            });
            if *shared {
                // Independent objects must not serialize on the entry proof.
                if code {
                    let mut retained = self.targets.retained[self.oi].lock().unwrap();
                    if retained.last() != Some(&target) {
                        retained.push(target);
                    }
                } else {
                    self.targets.data[self.oi].store(true, std::sync::atomic::Ordering::Relaxed);
                }
            }
        } else if code && has_addend(self.machine, relocation, self.source) {
            self.targets.targets.lock().unwrap().entry.push(target);
        }
    }
}

fn shareable(roles: &[Option<bald_pe_comdat::Comdat<'_>>], mut si: usize) -> bool {
    for _ in 0..roles.len() {
        match roles[si] {
            Some(bald_pe_comdat::Comdat::Leader { selection, .. }) => {
                return selection != bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES;
            }
            Some(bald_pe_comdat::Comdat::Associative { parent }) => si = parent.index(),
            _ => return false,
        }
    }
    false
}

/// Canonical entry addresses with displacements, and private contribution addresses
/// which a COMDAT contribution may retain after its provider changes.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct CodeReferences {
    pub entry: Vec<u64>,
    pub retained: Vec<u64>,
    /// Objects whose shared contributions address their own private data.
    pub data_objects: Vec<u64>,
}

impl CodeReferences {
    pub fn append(&mut self, mut other: Self) {
        self.entry.append(&mut other.entry);
        self.retained.append(&mut other.retained);
        self.data_objects.append(&mut other.data_objects);
    }
    pub fn normalize(&mut self) {
        self.entry.sort_unstable();
        self.entry.dedup();
        self.retained.sort_unstable();
        self.retained.dedup();
        self.data_objects.sort_unstable();
        self.data_objects.dedup();
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for targets in [&self.entry, &self.retained, &self.data_objects] {
            bald_cache_codec::write_usize(&mut out, targets.len());
            for target in targets {
                out.extend_from_slice(&target.to_le_bytes());
            }
        }
        out
    }
    pub fn decode(bytes: &[u8]) -> Option<Self> {
        let mut c = bald_cache_codec::Cursor::new(bytes);
        let mut read = || {
            let targets = (0..c.count(8)?)
                .map(|_| Some(u64::from_le_bytes(c.array::<8>()?)))
                .collect::<Option<Vec<_>>>()?;
            targets.is_sorted().then_some(targets)
        };
        let refs = Self {
            entry: read()?,
            retained: read()?,
            data_objects: read()?,
        };
        c.is_done().then_some(refs)
    }
}

pub fn is_address(machine: u16, kind: u16) -> bool {
    if machine == IMAGE_FILE_MACHINE_ARM64 {
        !matches!(kind, IMAGE_REL_ARM64_ABSOLUTE | IMAGE_REL_ARM64_SECTION)
    } else {
        !matches!(kind, IMAGE_REL_AMD64_ABSOLUTE | IMAGE_REL_AMD64_SECTION)
    }
}

/// Does this relocation carry a nonzero displacement from its target?
/// A function-entry jump preserves the entry address, but cannot preserve
/// an address inside or before the function. Unknown/malformed fields are
/// conservative; a full relocation pass reports them.
#[inline]
pub fn has_addend(machine: u16, relocation: Reloc, data: &[u8]) -> bool {
    let at = relocation.virtual_address as usize;
    let kind = relocation.rtype;
    if machine != IMAGE_FILE_MACHINE_ARM64 {
        return match kind {
            IMAGE_REL_AMD64_ABSOLUTE | IMAGE_REL_AMD64_SECTION => false,
            IMAGE_REL_AMD64_ADDR64 => read_u64_le(data, at).is_none_or(|v| v != 0),
            _ => read_u32_le(data, at).is_none_or(|v| v != 0),
        };
    }
    let mask = match kind {
        IMAGE_REL_ARM64_ABSOLUTE | IMAGE_REL_ARM64_SECTION => return false,
        IMAGE_REL_ARM64_ADDR64 => return read_u64_le(data, at).is_none_or(|v| v != 0),
        IMAGE_REL_ARM64_ADDR32
        | IMAGE_REL_ARM64_ADDR32NB
        | IMAGE_REL_ARM64_REL32
        | IMAGE_REL_ARM64_SECREL => u32::MAX,
        IMAGE_REL_ARM64_BRANCH26 => 0x03ff_ffff,
        IMAGE_REL_ARM64_BRANCH19 => 0x00ff_ffe0,
        IMAGE_REL_ARM64_BRANCH14 => 0x0007_ffe0,
        IMAGE_REL_ARM64_PAGEBASE_REL21 | IMAGE_REL_ARM64_REL21 => 0x60ff_ffe0,
        IMAGE_REL_ARM64_PAGEOFFSET_12A
        | IMAGE_REL_ARM64_PAGEOFFSET_12L
        | IMAGE_REL_ARM64_SECREL_HIGH12A
        | IMAGE_REL_ARM64_SECREL_LOW12A
        | IMAGE_REL_ARM64_SECREL_LOW12L => 0x003f_fc00,
        _ => return true,
    };
    read_u32_le(data, at).is_none_or(|v| v & mask != 0)
}

pub fn unwind(name: &[u8]) -> bool {
    [b".pdata".as_slice(), b".xdata"].iter().any(|prefix| {
        name.strip_prefix(*prefix)
            .is_some_and(|tail| tail.is_empty() || tail[0] == b'$')
    })
}

#[cfg(test)]
mod tests {
    use super::has_addend;
    use bald_coff_types::{
        IMAGE_FILE_MACHINE_AMD64, IMAGE_FILE_MACHINE_ARM64, IMAGE_REL_AMD64_ADDR64,
        IMAGE_REL_ARM64_BRANCH14, IMAGE_REL_ARM64_BRANCH19, IMAGE_REL_ARM64_BRANCH26,
        IMAGE_REL_ARM64_PAGEBASE_REL21, IMAGE_REL_ARM64_PAGEOFFSET_12L, Reloc, SymbolId,
    };

    #[test]
    fn arm_instructions_do_not_confuse_registers_and_opcodes_with_addends() {
        for (rtype, instruction, displacement) in [
            (IMAGE_REL_ARM64_BRANCH26, 0x9400_0000u32, 2),
            (IMAGE_REL_ARM64_BRANCH19, 0x5400_0001, 2 << 5),
            (IMAGE_REL_ARM64_BRANCH14, 0x3718_0007, 2 << 5),
            (IMAGE_REL_ARM64_PAGEBASE_REL21, 0x9000_0007, 1 << 29),
            (IMAGE_REL_ARM64_PAGEOFFSET_12L, 0xf940_00e7, 1 << 10),
        ] {
            let relocation = Reloc {
                virtual_address: 0,
                symbol: SymbolId::from_u32(0),
                rtype,
            };
            assert!(!has_addend(
                IMAGE_FILE_MACHINE_ARM64,
                relocation,
                &instruction.to_le_bytes()
            ));
            assert!(has_addend(
                IMAGE_FILE_MACHINE_ARM64,
                relocation,
                &(instruction | displacement).to_le_bytes()
            ));
        }
    }

    #[test]
    fn wide_and_truncated_fields_are_not_lost() {
        let relocation = Reloc {
            virtual_address: 0,
            symbol: SymbolId::from_u32(0),
            rtype: IMAGE_REL_AMD64_ADDR64,
        };
        assert!(!has_addend(IMAGE_FILE_MACHINE_AMD64, relocation, &[0; 8]));
        assert!(has_addend(
            IMAGE_FILE_MACHINE_AMD64,
            relocation,
            &0x1_0000_0000u64.to_le_bytes()
        ));
        assert!(has_addend(IMAGE_FILE_MACHINE_AMD64, relocation, &[0; 4]));
    }
}
