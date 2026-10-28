//! Dynamic signing records are separate from unsigned RELATIVE/RELR records.
use anyhow::{Context as _, Result, ensure};
use bald_aarch64_pauth_relocs::{
    R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_GLOB_DAT, R_AARCH64_AUTH_IRELATIVE,
    R_AARCH64_AUTH_RELATIVE, R_AARCH64_AUTH_TLSDESC,
};
use bald_elf_types::{Arch, STT_GNU_IFUNC, STT_SECTION};
use bald_got_types::{GotEntry, GotTable, GotTarget};
use bald_input_types::{FileRef, InputSectionId, InputSymbolId, SymbolId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection};
use bald_layout_placement::{Deletions, MERGE_SEC, Placement, legacy};
use bald_layout_types::{DynInfo, IpltTable};
use bald_resolve_types::{Definition, Resolution};

pub struct Context<'a, 'link> {
    pub arch: Arch,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub got: &'a GotTable,
    pub got_addr: u64,
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub values: &'a [&'link [SymbolValue]],
    pub deletions: &'a Deletions,
    pub merge: &'a [FragMap<'link>],
    pub dynamic: Option<&'a DynInfo>,
    pub iplt: &'a IpltTable,
    pub resolvers: &'a [u64],
    pub tls_base: u64,
}
impl Context<'_, '_> {
    fn symbolic(&self, target: GotTarget) -> Option<u32> {
        let GotTarget::Global(global) = target else {
            return None;
        };
        let dynamic = self.dynamic?;
        if dynamic.metadata.preemptible.contains(&global)
            || matches!(
                self.resolution.globals[global.index()].def,
                Definition::Dynamic { .. }
            )
        {
            dynamic
                .metadata
                .dynsym_map
                .get(global)
                .map(|index| index.get())
        } else {
            None
        }
    }
    fn value(&self, target: GotTarget) -> u64 {
        bald_reloc::got_target_value(target, self.resolution, self.values)
    }
    fn ifunc(&self, target: GotTarget) -> Option<u64> {
        let ty = match target {
            GotTarget::Local(file, sym) => self.files[file.index()].symbols[sym.index()].sym_type(),
            GotTarget::Global(global) => match self.resolution.globals[global.index()].def {
                Definition::Section(site) => {
                    self.files[site.file.index()].symbols[site.sym.index()].sym_type()
                }
                Definition::Dynamic { sym_type, .. } | Definition::Absolute { sym_type, .. } => {
                    sym_type
                }
                Definition::Common { .. }
                | Definition::LinkerDefined
                | Definition::WeakUndef
                | Definition::DeferredUndef
                | Definition::DiscardedCommon { .. } => 0,
            },
        };
        if ty != STT_GNU_IFUNC || self.symbolic(target).is_some() {
            return None;
        }
        Some(
            self.iplt
                .slots
                .get(&target)
                .and_then(|slot| self.resolvers.get(slot.index()))
                .copied()
                .unwrap_or_else(|| self.value(target)),
        )
    }
}

pub fn write(output: &mut [u8], context: Context<'_, '_>) -> Result<()> {
    let Some(auth) = &context.got.auth else {
        return Ok(());
    };
    let Some(index) = auth.section else {
        return Ok(());
    };
    let section = &context.outsecs[index];
    if section.is_nobits() {
        return Ok(());
    }
    let size = auth
        .count()
        .checked_mul(24)
        .context("PAuth signing table size overflow")?;
    let first = section
        .size
        .checked_sub(size)
        .context("PAuth signing table exceeds relocation section")?;
    let start = section
        .offset
        .get()
        .checked_add(first)
        .context("PAuth signing table offset overflow")? as usize;
    let mut records = Vec::with_capacity(auth.count() as usize);
    let mut emit = |place: u64, kind: u32, symbol: u32, addend: i64| -> Result<()> {
        records.push((place, kind, symbol, addend));
        Ok(())
    };
    for &(file, site) in &auth.absolute {
        let object = context.files[file.index()];
        let input_section = site.section().index();
        let relocation = object
            .relas_for(input_section)?
            .at(site.relocation().index());
        let target_id = InputSymbolId::new(file, SymbolId::from_u32(relocation.sym()));
        let target = bald_reloc::got_target(object, context.resolution, target_id)?;
        let placement = &context.placements[file.index()][input_section];
        let host = &context.outsecs[placement.out_sec.output_index()];
        let input_offset = context.deletions.remap(
            InputSectionId::new(file, site.section()),
            relocation.r_offset,
        );
        let input_offset = legacy::offset(object, input_section, &host.name, input_offset)?;
        let address = host.addr + placement.offset + input_offset;
        if let Some(symbol) = context.symbolic(target) {
            emit(address, R_AARCH64_AUTH_ABS64, symbol, relocation.r_addend)?;
        } else if let Some(resolver) = context.ifunc(target) {
            emit(
                address,
                R_AARCH64_AUTH_IRELATIVE,
                0,
                resolver.wrapping_add_signed(relocation.r_addend) as i64,
            )?;
        } else {
            let symbol = &object.symbols[relocation.sym() as usize];
            let value = if symbol.sym_type() == STT_SECTION
                && let Some(real) = object.sym_real_section(relocation.sym() as usize)
                && context.placements[file.index()][real.index()].out_sec == MERGE_SEC
            {
                let placement = &context.placements[file.index()][real.index()];
                context.merge[placement.merge_map().index()]
                    .map_addr(
                        context.outsecs,
                        symbol.st_value.wrapping_add_signed(relocation.r_addend),
                    )
                    .map_err(anyhow::Error::msg)?
            } else {
                let addend = bald_reloc::relaxed_addend(
                    object,
                    context.deletions,
                    target_id,
                    relocation.r_addend,
                );
                context.value(target).wrapping_add_signed(addend)
            };
            emit(address, R_AARCH64_AUTH_RELATIVE, 0, value as i64)?;
        }
    }
    // GOT order is deterministic, unlike hash-set iteration order.
    for &(entry, slot) in &context.got.entries {
        match entry {
            GotEntry::Addr(target) if auth.addresses.contains(&target) => {
                let address = context.got_addr + slot;
                if let Some(symbol) = context.symbolic(target) {
                    emit(address, R_AARCH64_AUTH_GLOB_DAT, symbol, 0)?;
                } else if let Some(resolver) = context.ifunc(target) {
                    emit(address, R_AARCH64_AUTH_IRELATIVE, 0, resolver as i64)?;
                } else {
                    emit(
                        address,
                        R_AARCH64_AUTH_RELATIVE,
                        0,
                        context.value(target) as i64,
                    )?;
                }
            }
            GotEntry::TlsDesc(target) if auth.descriptors.contains(&target) => {
                let symbol = context.symbolic(target);
                let addend = if symbol.is_some() {
                    0
                } else {
                    context.value(target).wrapping_sub(context.tls_base) as i64
                };
                emit(
                    context.got_addr + slot,
                    R_AARCH64_AUTH_TLSDESC,
                    symbol.unwrap_or(0),
                    addend,
                )?;
            }
            GotEntry::Addr(_)
            | GotEntry::AddrAt(..)
            | GotEntry::TpOff(_)
            | GotEntry::TpOffAt(..)
            | GotEntry::NegTpOff(_)
            | GotEntry::TlsIndex(_)
            | GotEntry::TlsLdIndex
            | GotEntry::TlsDesc(_)
            | GotEntry::DtpOff(_)
            | GotEntry::DtpOffAt(..) => (),
        }
    }
    ensure!(
        records.len() as u64 * 24 == size,
        "PAuth signing relocation count mismatch"
    );
    // Static signing tables have no outer dynamic ordering pass. Resolvers
    // may read other signed words, which must already be materialized.
    records.sort_by_key(|&(_, kind, _, _)| kind == R_AARCH64_AUTH_IRELATIVE);
    // Dynamic tables are staged in native order and swapped by their owner.
    let big = context.arch.big_endian() && context.dynamic.is_none();
    let mut offset = start;
    for (place, kind, symbol, addend) in records {
        let end = offset
            .checked_add(24)
            .filter(|&end| end <= output.len())
            .context("PAuth relocation write exceeds output")?;
        let bytes = &mut output[offset..end];
        for (at, value) in [
            (0, place),
            (8, (u64::from(symbol) << 32) | u64::from(kind)),
            (16, addend as u64),
        ] {
            bytes[at..at + 8].copy_from_slice(&if big {
                value.to_be_bytes()
            } else {
                value.to_le_bytes()
            });
        }
        offset = end;
    }
    Ok(())
}
