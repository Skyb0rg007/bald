//! Architecture-specific dispatch around the small encoding crates.

use anyhow::Result;

use bald_elf::{
    R_386_GOT32, R_386_GOT32X, R_386_TLS_GD, R_386_TLS_GD_32, R_386_TLS_GOTIE, R_386_TLS_IE,
    R_386_TLS_IE_32, R_386_TLS_LDM, R_386_TLS_LDM_32, R_AARCH64_ADR_GOT_PAGE, R_AARCH64_CALL26,
    R_AARCH64_JUMP26, R_AARCH64_LD64_GOT_LO12_NC, R_AARCH64_LD64_GOTPAGE_LO15,
    R_AARCH64_TLSDESC_ADD_LO12, R_AARCH64_TLSDESC_ADR_PAGE21, R_AARCH64_TLSDESC_CALL,
    R_AARCH64_TLSDESC_LD64_LO12, R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21,
    R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC,
};
use bald_elf_abi::Rela;
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_layout_types::GotEntry;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_reloc::got_target;
use bald_resolve_types::Resolution;

use crate::{aarch64, i386, reloc_err};
use bald_output_apply_sh4 as sh4;

pub(super) struct ApplyInput<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub rela: &'a Rela,
    pub shared_dyn: Option<&'a DynamicLayout<'a>>,
    pub off: usize,
    pub rtype: u32,
    pub sym_idx: usize,
    pub symbol: i64,
    pub addend: i64,
    pub place: i64,
    pub thread_pointer: i64,
}

/// Apply one AArch64 relocation. Inlining retains the compile-time removal of
/// this entire path from both x86 instantiations of the outer loop.
#[inline(always)]
pub(super) fn apply_aarch64(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        rela,
        shared_dyn,
        off,
        rtype,
        sym_idx,
        symbol,
        addend,
        place,
        thread_pointer,
    } = input;
    let err_ctx = |what: &str| reloc_err(obj, rtype, sym_idx, what);
    let target_id = InputSymbolId::new(job.section.file(), SymbolId::from_u32(rela.sym()));
    // GOT-relative forms reference a GOT slot's address, not the symbol's.
    // Address loads use an Addr slot, TLS initial-exec a TpOff slot, and a
    // kept TLSDESC descriptor a 16-byte TlsDesc slot.
    let got_slot = match rtype {
        R_AARCH64_ADR_GOT_PAGE | R_AARCH64_LD64_GOT_LO12_NC | R_AARCH64_LD64_GOTPAGE_LO15 => {
            let target = got_target(obj, resolution, target_id)?;
            Some(layout.got_addr + layout.got.offset_of(GotEntry::Addr(target)))
        }
        R_AARCH64_TLSIE_ADR_GOTTPREL_PAGE21 | R_AARCH64_TLSIE_LD64_GOTTPREL_LO12_NC => {
            let target = got_target(obj, resolution, target_id)?;
            Some(layout.got_addr + layout.got.offset_of(GotEntry::TpOff(target)))
        }
        R_AARCH64_TLSDESC_ADR_PAGE21
        | R_AARCH64_TLSDESC_LD64_LO12
        | R_AARCH64_TLSDESC_ADD_LO12
        | R_AARCH64_TLSDESC_CALL => {
            let target = got_target(obj, resolution, target_id)?;
            if layout.shared {
                Some(layout.got_addr + layout.got.offset_of(GotEntry::TlsDesc(target)))
            } else if layout.dynamic.as_ref().is_some_and(|dynamic| {
                bald_reloc::interposable_gidx(obj, resolution, dynamic.preemptible, target_id)
                    .is_some()
            }) {
                Some(layout.got_addr + layout.got.offset_of(GotEntry::TpOff(target)))
            } else {
                None
            }
        }
        _ => None,
    };

    // Calls to preemptible exports route through the PLT. Calls beyond the
    // architectural branch range route through a layout-created veneer.
    let (mut branch_symbol, mut branch_addend) = (symbol, addend);
    if matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
        && let Some(dynamic) = shared_dyn
        && sym_idx >= obj.first_global
    {
        let global =
            resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
        if dynamic.preemptible.contains(&global)
            && let Some(address) = dynamic.plt_addr(layout.outsecs, global)
        {
            branch_symbol = address as i64;
            branch_addend = 0;
        }
    }
    if matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
        && let Some(routes) = layout.branch_routes
        && let Some(&target) = routes.get(&(branch_symbol.wrapping_add(branch_addend) as u64))
    {
        let distance = (target as i64).wrapping_sub(place);
        if (-(1 << 27)..(1 << 27)).contains(&distance) && distance & 3 == 0 {
            branch_symbol = target as i64;
            branch_addend = 0;
            // A direct in-range destination supersedes a veneer for the old chain.
            return aarch64::apply(
                dst,
                aarch64::ApplyInput {
                    offset: off,
                    rtype,
                    symbol: branch_symbol,
                    addend: branch_addend,
                    place,
                    thread_pointer,
                    shared: layout.shared,
                    got_slot,
                    got_addr: layout.got_addr,
                },
                &err_ctx,
            );
        }
    }
    if matches!(rtype, R_AARCH64_CALL26 | R_AARCH64_JUMP26)
        && let Some(veneer) = layout.veneer_route.get(place as u64)
    {
        branch_symbol = veneer as i64;
        branch_addend = 0;
    }
    aarch64::apply(
        dst,
        aarch64::ApplyInput {
            offset: off,
            rtype,
            symbol: branch_symbol,
            addend: branch_addend,
            place,
            thread_pointer,
            shared: layout.shared,
            got_slot,
            got_addr: layout.got_addr,
        },
        &err_ctx,
    )
}

/// Apply one i386 relocation. Inlining retains the compile-time removal of
/// this path from AArch64 and x86-64 instantiations of the outer loop.
#[inline(always)]
pub(super) fn apply_i386(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let err_ctx = |what: &str| reloc_err(input.obj, input.rtype, input.sym_idx, what);
    let target_id = InputSymbolId::new(
        input.job.section.file(),
        SymbolId::from_u32(input.rela.sym()),
    );
    // The GOT-relative forms name a slot allocated during the scan.
    let got_slot = match input.rtype {
        R_386_GOT32 | R_386_GOT32X => {
            let target = got_target(input.obj, input.resolution, target_id)?;
            Some(input.layout.got_addr + input.layout.got.offset_of(GotEntry::Addr(target)))
        }
        R_386_TLS_IE | R_386_TLS_IE_32 | R_386_TLS_GOTIE => {
            let target = got_target(input.obj, input.resolution, target_id)?;
            Some(input.layout.got_addr + input.layout.got.offset_of(GotEntry::TpOff(target)))
        }
        R_386_TLS_GD | R_386_TLS_GD_32 => {
            let target = got_target(input.obj, input.resolution, target_id)?;
            Some(input.layout.got_addr + input.layout.got.offset_of(GotEntry::TlsIndex(target)))
        }
        R_386_TLS_LDM | R_386_TLS_LDM_32 => {
            Some(input.layout.got_addr + input.layout.got.offset_of(GotEntry::TlsLdIndex))
        }
        _ => None,
    };
    i386::apply(
        dst,
        i386::ApplyInput {
            offset: input.off,
            rtype: input.rtype,
            symbol: input.symbol,
            addend: input.addend,
            place: input.place,
            thread_pointer: input.thread_pointer,
            // The base PIC code holds in %ebx: `.got.plt` when there is a
            // PLT, `.got` otherwise — `_GLOBAL_OFFSET_TABLE_`'s address.
            got: input.layout.got_base as i64,
            got_slot,
        },
        &err_ctx,
    )
}

/// Apply one SH-4 relocation. A call to a preemptible export of a shared
/// library goes through its PLT entry, so the loader can interpose it.
#[inline(always)]
pub(super) fn apply_sh4(dst: &mut [u8], input: ApplyInput<'_, '_>) -> Result<()> {
    let err_ctx = |what: &str| reloc_err(input.obj, input.rtype, input.sym_idx, what);
    let layout = input.layout;
    let got_slot = match sh4::got_slot_kind(input.rtype) {
        None => None,
        Some(kind) => {
            let entry = if kind == sh4::GotSlot::TlsLdIndex {
                GotEntry::TlsLdIndex
            } else {
                let target_id = InputSymbolId::new(
                    input.job.section.file(),
                    SymbolId::from_u32(input.rela.sym()),
                );
                let target = got_target(input.obj, input.resolution, target_id)?;
                match kind {
                    sh4::GotSlot::Addr => GotEntry::Addr(target),
                    sh4::GotSlot::TpOff => GotEntry::TpOff(target),
                    _ => GotEntry::TlsIndex(target),
                }
            };
            Some(layout.got_addr + layout.got.offset_of(entry))
        }
    };
    let mut symbol = input.symbol;
    if sh4::is_call(input.rtype)
        && let Some(dynamic) = input.shared_dyn
        && input.sym_idx >= input.obj.first_global
    {
        let file = input.job.section.file().index();
        let global = input.resolution.file_globals[file][input.sym_idx - input.obj.first_global];
        if dynamic.preemptible.contains(&global)
            && let Some(address) = dynamic.plt_addr(layout.outsecs, global)
        {
            symbol = address as i64;
        }
    }
    sh4::apply(
        dst,
        sh4::ApplyInput {
            offset: input.off,
            rtype: input.rtype,
            symbol,
            addend: input.addend,
            place: input.place,
            thread_pointer: input.thread_pointer,
            tls_base: layout.tls_vaddr as i64,
            got: layout.got_addr as i64,
            got_slot,
        },
        &err_ctx,
    )
}
