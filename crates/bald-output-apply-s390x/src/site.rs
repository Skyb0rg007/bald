//! The link-state half of an s390x relocation: which GOT slot it names,
//! what its TLS access became, whether a call goes through the PLT. The
//! answers repeat the scan's (`bald-reloc-scan-s390x`), from the same
//! predicates.

use anyhow::Result;
use bald_got_types::{GotEntry, GotTarget};

use bald_elf_abi::Rela;
use bald_elf_s390x::{
    R_390_GOT12, R_390_GOT16, R_390_GOT20, R_390_GOT32, R_390_GOT64, R_390_GOTENT, R_390_GOTPLT12, R_390_GOTPLT16,
    R_390_GOTPLT20, R_390_GOTPLT32, R_390_GOTPLT64, R_390_GOTPLTENT, R_390_PLT12DBL, R_390_PLT16DBL, R_390_PLT24DBL,
    R_390_PLT32, R_390_PLT32DBL, R_390_PLT64, R_390_PLTOFF16, R_390_PLTOFF32, R_390_PLTOFF64, R_390_TLS_GD32,
    R_390_TLS_GD64, R_390_TLS_GOTIE12, R_390_TLS_GOTIE20, R_390_TLS_GOTIE32, R_390_TLS_GOTIE64, R_390_TLS_IE32,
    R_390_TLS_IE64, R_390_TLS_IEENT, R_390_TLS_LDM32, R_390_TLS_LDM64,
};
use bald_elf_types::STT_GNU_IFUNC;
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};

use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_reloc_scan::{GF_BASE_REL, TlsForm, tls_form};
use bald_resolve_types::{Definition, Resolution};

use crate::{ApplyInput, apply};

/// One relocation of a copy job, with S, A and P already worked out by the
/// target-neutral loop.
pub struct Site<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub rela: &'a Rela,
    pub shared_dyn: Option<&'a DynamicLayout<'a>>,
    pub offset: usize,
    pub sym_idx: usize,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
}

/// Apply one relocation of a copy job.
#[inline]
pub fn apply_site(dst: &mut [u8], site: Site<'_, '_>, err: &dyn Fn(&str) -> anyhow::Error) -> Result<()> {
    let Site { job, obj, resolution, layout, rela, shared_dyn, offset, sym_idx, symbol, addend, place } = site;
    let rtype = rela.rtype();
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    let global = (sym_idx >= obj.first_global)
        .then(|| resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global]);
    let interposable = layout.dynamic.is_some()
        && global.is_some_and(|global| layout.global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0);
    let tls = tls_form(layout.shared, interposable);
    let ld_relaxed = !layout.shared;
    // The target-neutral loop validated the symbol, and its global index was
    // resolved above. Reuse it for each slot instead of looking it up again.
    let target = bald_reloc_scan::target_of(global, target_id);
    let slot_of = |entry: fn(GotTarget) -> GotEntry| -> Result<u64> {
        Ok(layout.got_addr + layout.got.offset_of(entry(target))?)
    };
    let got_slot = match rtype {
        R_390_GOT12 | R_390_GOT16 | R_390_GOT20 | R_390_GOT32 | R_390_GOT64 | R_390_GOTPLT12 | R_390_GOTPLT16
        | R_390_GOTPLT20 | R_390_GOTPLT32 | R_390_GOTPLT64 | R_390_GOTENT | R_390_GOTPLTENT => {
            Some(slot_of(GotEntry::Addr)?)
        }
        R_390_TLS_GOTIE12 | R_390_TLS_GOTIE20 | R_390_TLS_GOTIE32 | R_390_TLS_GOTIE64 | R_390_TLS_IEENT
        | R_390_TLS_IE32 | R_390_TLS_IE64 => Some(slot_of(GotEntry::TpOff)?),
        R_390_TLS_GD32 | R_390_TLS_GD64 => match tls {
            TlsForm::GeneralDynamic => Some(slot_of(GotEntry::TlsIndex)?),
            TlsForm::InitialExec => Some(slot_of(GotEntry::TpOff)?),
            TlsForm::LocalExec => None,
        },
        R_390_TLS_LDM32 | R_390_TLS_LDM64 if !ld_relaxed => {
            Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsLdIndex)?)
        }
        _ => None,
    };
    let definition = global.map(|global| resolution.globals[global.index()].def);
    let undef_weak = global.is_some_and(|g| resolution.globals[g.index()].is_unbound_weak());
    // GNU turns LARL of a locally bound undefined weak into an absolute
    // zero load, including in DSOs where a PC-relative zero would load B.
    if !layout.lld
        && !interposable
        && undef_weak
        && symbol == 0
        && rtype == bald_elf_s390x::R_390_PC32DBL
        && let Some(start) = offset.checked_sub(2)
        && let Some(insn) = dst.get_mut(start..start + 6)
        && insn[0] == 0xc0
        && insn[1] & 15 == 0
    {
        insn.copy_from_slice(&[0xe3, insn[1] & 0xf0, 0, 0, 0, 0x71]);
        return Ok(());
    }
    // Every PLT form names L, including literals outside executable input.
    // Weak imports keep S == 0 even when the scan allocated a callable L.
    let mut s = symbol;
    if matches!(
        rtype,
        R_390_PLT12DBL
            | R_390_PLT16DBL
            | R_390_PLT24DBL
            | R_390_PLT32
            | R_390_PLT32DBL
            | R_390_PLT64
            | R_390_PLTOFF16
            | R_390_PLTOFF32
            | R_390_PLTOFF64
    ) && let Some(global) = global
    {
        let address = if let Some(dynamic) = shared_dyn {
            dynamic.preemptible_plt(layout.outsecs, global)
        } else if symbol == 0 {
            layout.dynamic.as_ref().and_then(|dynamic| dynamic.plt_addr(layout.outsecs, global))
        } else {
            None
        };
        if let Some(address) = address {
            s = address as i64;
        }
    }
    // `lgrl` of a GOT slot may become `larl` when the address is fixed
    // relative to the code: defined in this image and not preemptible. A
    // local must also not be absolute (a PIC image would move it) or an
    // IFUNC (whose slot holds the resolved function).
    let pc_relative_const = rtype == R_390_GOTENT
        && !interposable
        && match definition {
            Some(Definition::Section(_) | Definition::Common { .. }) => {
                (!layout.shared && !layout.pie)
                    || global.is_some_and(|global| layout.global_flags[global.index()] & GF_BASE_REL != 0)
            }
            Some(_) => false,
            None => obj
                .symbols
                .get(sym_idx)
                .is_some_and(|sym| !sym.is_undef() && !sym.is_abs() && sym.sym_type() != STT_GNU_IFUNC),
        };
    let writable_import_pc = !layout.lld
        && !layout.shared
        && obj.sections[job.section.section().index()].sh_flags & bald_elf_types::SHF_WRITE != 0
        && global.is_some_and(|id| {
            matches!(resolution.globals[id.index()].def,
            Definition::Dynamic { source, .. } if source.dso().is_some())
                && !bald_reloc_scan::dynamic_pc32(resolution, id)
        });
    let loader_pc = matches!(rtype, bald_elf_s390x::R_390_PC32 | bald_elf_s390x::R_390_PC64)
        && (rtype == bald_elf_s390x::R_390_PC64 && (layout.shared || layout.pie) || writable_import_pc)
        && interposable
        && global.is_none_or(|g| layout.global_flags[g.index()] & (bald_reloc_scan::GF_RELAXABLE | GF_BASE_REL) == 0);
    // GNU rewrites these weak targets regardless of addend. Even an ordinary
    // instruction has addend +2, compensating for the relocated field offset.
    if !layout.lld
        && rtype == bald_elf_s390x::R_390_PC32DBL
        && undef_weak
        && (!layout.shared || !interposable)
        && symbol == 0
        && crate::rewrite_undefined_weak(dst, offset)
    {
        return Ok(());
    }
    apply(
        dst,
        ApplyInput {
            offset,
            rtype,
            symbol: if loader_pc { place } else { s },
            addend: if loader_pc { 0 } else { addend },
            place,
            thread_pointer: if layout.lld
                && s == 0
                && layout.weak_tls(
                    obj,
                    resolution,
                    bald_input_types::InputSymbolId::new(
                        job.section.file(),
                        bald_input_types::SymbolId::from_u32(rela.sym()),
                    ),
                ) {
                0
            } else {
                layout.tp_addr as i64
            },
            tls_block: layout.tls_vaddr as i64,
            got: layout.got_base as i64,
            got_slot,
            tls,
            ld_relaxed,
            pc_relative_const,
            undef_weak,
            lld: layout.lld,
        },
        err,
    )
}
