//! GNU protected-data addresses use a GOT load instead of split COPY storage.

use bald_binary_read::endian::{Be, ByteOrder};
use bald_dynamic::SharedObject;
use bald_elf_ppc32::{R_PPC_ADDR16_HA, R_PPC_ADDR16_LO};
use bald_elf_types::STT_OBJECT;
use bald_reloc_records::Relocations;
use bald_reloc_scan::{GF_DYNAMIC, GF_RELAXABLE};
use bald_resolve_types::{Definition, Resolution};

#[inline]
pub fn imported(flags: u8) -> bool {
    flags & (GF_DYNAMIC | GF_RELAXABLE) == GF_DYNAMIC | GF_RELAXABLE
}

/// The otherwise-unused DYNAMIC+RELAXABLE combination marks GNU PPC32
/// protected data imports whose address-forming pair can load a GOT slot.
pub fn mark(dsos: &[SharedObject<'_>], resolution: &Resolution<'_>, flags: &mut [u8]) {
    let aliases = bald_dso_aliases::StrongAliases::default();
    for (global, flag) in resolution.globals.iter().zip(flags) {
        if let Definition::Dynamic { source, sym_type: STT_OBJECT, .. } = global.def
            && let Some(provider) = source.dso()
            && let Some(dso) = dsos.get(provider.index())
            && dso.definition(global.name()).is_some_and(|symbol| {
                symbol.protected
                    || symbol.weak
                        && aliases.find(dsos, provider.index(), symbol).is_some_and(|(_, strong)| strong.protected)
            })
        {
            *flag |= GF_DYNAMIC | GF_RELAXABLE;
        }
    }
}

pub fn needed(dsos: &[SharedObject<'_>], resolution: &Resolution<'_>) -> bool {
    let aliases = bald_dso_aliases::StrongAliases::default();
    !dsos.is_empty()
        && resolution.globals.iter().any(|global| {
            matches!(global.def, Definition::Dynamic { source, sym_type: STT_OBJECT, .. }
            if source.dso().is_some_and(|provider| dsos.get(provider.index())
                .and_then(|dso| dso.definition(global.name())).is_some_and(|symbol| symbol.protected
                    || symbol.weak && aliases.find(dsos, provider.index(), symbol).is_some_and(|(_, strong)| strong.protected))))
        })
}

/// Protected high halves requiring an out-of-line load. Inline lis/addi
/// pairs need no stub; every other lis returns with the full data address.
pub fn sites(
    obj: &bald_input_types::ObjectFile<'_>,
    file: usize,
    resolution: &Resolution<'_>,
    flags: &[u8],
    placements: &[bald_layout_placement::Placement],
    folded: impl Fn(usize) -> bool,
) -> anyhow::Result<Vec<(usize, usize, u32)>> {
    let mut sites = Vec::new();
    for (section, placement) in placements.iter().enumerate() {
        if placement.out_sec.output_section().is_none()
            || folded(section)
            || obj.sections[section].sh_flags & bald_elf_types::SHF_EXECINSTR == 0
        {
            continue;
        }
        let bytes = obj.section_bytes(section)?;
        let relas = obj.relas_for(section)?;
        let mut high_registers = rustc_hash::FxHashMap::default();
        for (index, rela) in relas.iter().enumerate() {
            if !matches!(rela.rtype(), R_PPC_ADDR16_HA | R_PPC_ADDR16_LO) {
                continue;
            }
            let Some(global) = (rela.sym() as usize)
                .checked_sub(obj.first_global)
                .and_then(|local| resolution.file_globals[file].get(local))
            else {
                continue;
            };
            if !imported(flags[global.index()]) {
                continue;
            }
            let offset =
                rela.r_offset.checked_sub(2).ok_or_else(|| anyhow::anyhow!("invalid PPC32 high-half offset"))? as usize;
            let instruction =
                bytes.get(offset..offset + 4).ok_or_else(|| anyhow::anyhow!("invalid PPC32 high-half instruction"))?;
            let instruction = u32::from_be_bytes(instruction.try_into().unwrap());
            anyhow::ensure!(rela.r_offset & 3 == 2, "unaligned protected PPC32 address sequence");
            if rela.rtype() == R_PPC_ADDR16_LO {
                let base = instruction >> 16 & 31;
                // A stub replaces the matching lis with the full address;
                // the original addi or D-form load/store then uses its addend.
                anyhow::ensure!(
                    (instruction >> 26 == 14 || (32..=55).contains(&(instruction >> 26)))
                        && base != 0
                        && high_registers.get(&(rela.sym(), base)).is_some_and(|&offset| offset < rela.r_offset),
                    "unsupported protected PPC32 low-half sequence"
                );
                continue;
            }
            anyhow::ensure!(
                instruction >> 26 == 15
                    && instruction >> 16 & 31 == 0
                    && instruction >> 21 & 31 != 0
                    && rela.r_addend == 0,
                "unsupported protected PPC32 address sequence"
            );
            high_registers.insert((rela.sym(), instruction >> 21 & 31), rela.r_offset);
            if !pair(bytes, relas, index) {
                sites.push((section, offset, global.get()));
            }
        }
    }
    Ok(sites)
}

/// Write a load-and-return stub while preserving the lis destination.
pub fn write_stub(output: &mut [u8], site: (usize, u64), stub: (usize, u64), got: u32) -> anyhow::Result<()> {
    let register = u32::from_be_bytes(output[site.0..site.0 + 4].try_into().unwrap()) >> 21 & 31;
    let branch = |from: u64, to: u64| -> anyhow::Result<u32> {
        let distance = to.wrapping_sub(from) as i64;
        anyhow::ensure!(
            (-bald_elf_ppc32::BRANCH_RANGE..bald_elf_ppc32::BRANCH_RANGE).contains(&distance),
            "PPC32 protected-data stub out of range"
        );
        Ok(0x4800_0000 | distance as u32 & 0x03ff_fffc)
    };
    output[site.0..site.0 + 4].copy_from_slice(&branch(site.1, stub.1)?.to_be_bytes());
    let words = [
        0x3c00_0000 | register << 21 | u32::from(bald_elf_ppc32::ha(u64::from(got))),
        0x8000_0000 | register << 21 | register << 16 | got & 0xffff,
        branch(stub.1 + 8, site.1 + 4)?,
        0x6000_0000,
    ];
    for (bytes, word) in output[stub.0..stub.0 + 16].as_chunks_mut::<4>().0.iter_mut().zip(words) {
        bytes.copy_from_slice(&word.to_be_bytes());
    }
    Ok(())
}

/// Recognize an adjacent lis/addi pair with one register and no addend.
/// Other supported D-form uses load the address through an out-of-line stub.
pub fn pair(bytes: &[u8], relas: &Relocations<'_>, index: usize) -> bool {
    let high = match relas.at(index).rtype() {
        R_PPC_ADDR16_HA => index,
        R_PPC_ADDR16_LO => match index.checked_sub(1) {
            Some(i) => i,
            None => return false,
        },
        _ => return false,
    };
    if high + 1 >= relas.len() {
        return false;
    }
    let (a, b) = (relas.at(high), relas.at(high + 1));
    if a.rtype() != R_PPC_ADDR16_HA
        || b.rtype() != R_PPC_ADDR16_LO
        || a.sym() != b.sym()
        || a.r_addend != 0
        || b.r_addend != 0
        || a.r_offset.checked_add(4) != Some(b.r_offset)
    {
        return false;
    }
    let Some(start) = a.r_offset.checked_sub(2).and_then(|o| usize::try_from(o).ok()) else {
        return false;
    };
    let Some(words) = bytes.get(start..).and_then(|b| b.get(..8)) else {
        return false;
    };
    let hi = Be::get_at::<u32>(words, 0);
    let lo = u32::from_be_bytes(words[4..].try_into().unwrap());
    hi >> 26 == 15
        && hi >> 16 & 31 == 0
        && lo >> 26 == 14
        && hi >> 21 & 31 == lo >> 16 & 31
        && hi >> 21 & 31 == lo >> 21 & 31
}
