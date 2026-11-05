//! Debug relocation tombstones and reachable legacy location-list rows.
use anyhow::{Context as _, Result};
use bald_elf_types::{Arch, SHF_ALLOC};
use bald_input_types::ObjectFile;
use bald_output_apply_types::{Job, RelocationLayout};
use bald_resolve_types::Resolution;

pub struct Tombstones {
    value: u64,
    folded: bool,
    arch: Arch,
    dtp: bald_output_apply_routing::tls::DtpRelocations,
}
impl Tombstones {
    #[inline(always)]
    pub fn new(obj: &ObjectFile<'_>, layout: &RelocationLayout<'_, '_>, job: &Job) -> Option<Self> {
        let section = job.section.section().index();
        if !layout.lld || obj.sections[section].sh_flags & SHF_ALLOC != 0 {
            return None;
        }
        let name = obj.section_name(&obj.sections[section]);
        Some(Self {
            value: bald_output_apply_routing::discarded::tombstone(obj, section, layout.dead_reloc, true)?,
            folded: !layout.icf_folded.is_empty() && !matches!(name, b".debug_line" | b".zdebug_line"),
            arch: layout.arch,
            dtp: bald_output_apply_routing::tls::DtpRelocations::new(layout.arch),
        })
    }

    /// Absolute symbols retain their value and addend. Imports have no output
    /// section; folded code loses its debug ownership except in line tables.
    #[cold]
    pub fn value(
        &self,
        obj: &ObjectFile<'_>,
        layout: &RelocationLayout<'_, '_>,
        resolution: &Resolution<'_>,
        job: &Job,
        symbol: usize,
    ) -> Option<u64> {
        obj.symbols.get(symbol)?;
        let unbound = if symbol < obj.first_global {
            obj.symbols[symbol].is_undef()
        } else {
            layout.symbol_flags[job.section.file().index()][symbol] & bald_input_types::symbol_flags::UNBOUND_IMPORT
                != 0
        };
        ((layout.symbol_flags[job.section.file().index()][symbol] & bald_input_types::symbol_flags::DISCARDED != 0
            && bald_output_apply_routing::kept_twin(obj, layout, job, symbol).is_none())
            || unbound
            || (self.folded
                && bald_output_apply_routing::discarded::folded_target(obj, layout, resolution, job, symbol)))
        .then_some(self.value)
    }

    #[cold]
    pub fn write(&self, rtype: u32, dst: &mut [u8], offset: usize, value: u64) -> Result<bool> {
        if matches!(self.arch, Arch::Riscv64 | Arch::Riscv32 | Arch::Riscv64Be | Arch::Riscv32Be)
            && rtype == bald_elf_types::R_RISCV_SET_ULEB128
        {
            let (_, len) = bald_output_apply_util::riscv::read_uleb128(dst, offset)?;
            anyhow::ensure!(
                bald_binary_write::write_uleb128_fixed(&mut dst[offset..offset + len], value),
                "debug ULEB128 tombstone exceeds field width"
            );
            return Ok(true);
        }
        if self.dtp.write_tombstone(rtype, dst, offset, value as i64) {
            return Ok(true);
        }
        let Some(width) = absolute_width(self.arch, rtype) else {
            return Ok(false);
        };
        let end = offset.checked_add(width).context("debug relocation offset overflow")?;
        let output = dst.get_mut(offset..end).context("debug relocation outside section")?;
        let big = self.arch.big_endian();
        if width == 4 {
            output.copy_from_slice(&if big { (value as u32).to_be_bytes() } else { (value as u32).to_le_bytes() });
        } else {
            output.copy_from_slice(&if big { value.to_be_bytes() } else { value.to_le_bytes() });
        }
        Ok(true)
    }
}

fn absolute_width(arch: Arch, rtype: u32) -> Option<usize> {
    use bald_elf_types::{
        R_386_32, R_AARCH64_ABS32, R_AARCH64_ABS64, R_ARM_ABS32, R_RISCV_32, R_RISCV_64, R_X86_64_32, R_X86_64_32S,
        R_X86_64_64,
    };
    let (word, dword) = match arch {
        Arch::X86_64 => {
            if rtype == R_X86_64_32S {
                return Some(4);
            }
            (R_X86_64_32, R_X86_64_64)
        }
        Arch::X86 => (R_386_32, u32::MAX),
        Arch::Aarch64 | Arch::Aarch64Be => (R_AARCH64_ABS32, R_AARCH64_ABS64),
        Arch::Arm | Arch::ArmBe => (R_ARM_ABS32, u32::MAX),
        Arch::Riscv64 | Arch::Riscv64Be | Arch::Riscv32 | Arch::Riscv32Be => (R_RISCV_32, R_RISCV_64),
        Arch::LoongArch64 | Arch::LoongArch32 => (bald_elf_loongarch::R_LARCH_32, bald_elf_loongarch::R_LARCH_64),
        Arch::Ppc32 => {
            if rtype == bald_elf_ppc32::R_PPC_UADDR32 {
                return Some(4);
            }
            (bald_elf_ppc32::R_PPC_ADDR32, u32::MAX)
        }
        Arch::Ppc64 | Arch::Ppc64Be | Arch::Ppc64V1 => {
            (bald_elf_ppc64::R_PPC64_ADDR32, bald_elf_ppc64_abi::R_PPC64_ADDR64)
        }
        Arch::Sparc64 => {
            if rtype == bald_elf_sparc64::R_SPARC_UA32 {
                return Some(4);
            }
            if rtype == bald_elf_sparc64::R_SPARC_UA64 {
                return Some(8);
            }
            (bald_elf_sparc64::R_SPARC_32, bald_elf_sparc64::R_SPARC_64)
        }
        // The generic applier already validates these fields; their absolute
        // types are classified by its existing target helper.
        Arch::S390x | Arch::Sh4 | Arch::Sh4Be | Arch::M68k => {
            return bald_output_apply_routing::tls::absolute(arch, rtype)
                .then_some(if arch == Arch::S390x && rtype == bald_elf_types::R_390_64 { 8 } else { 4 });
        }
    };
    if rtype == word {
        Some(4)
    } else if rtype == dword {
        Some(8)
    } else {
        None
    }
}

/// GNU clears entirely dead location lists. A dead row preceding a surviving
/// row must instead be empty and nonterminating, or that live row is hidden.
#[cold]
pub fn preserve_locations(
    layout: &RelocationLayout<'_, '_>,
    source: &[u8],
    output: &mut [u8],
    relocations: impl Clone + Iterator<Item = u64>,
) {
    if layout.dead_reloc.iter().any(|(pattern, _)| bald_symbol_pattern::matches_glob(pattern, b".debug_loc")) {
        return;
    }
    let word = if layout.arch.is_32bit() { 4 } else { 8 };
    let _ = bald_dwarf_read::locations::preserve_live_rows(source, output, word, layout.arch.big_endian(), relocations);
}
