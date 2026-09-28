//! The link-state half of applying an m68k relocation: which GOT entry a
//! type names, and whether a call routes through a PLT entry.

use anyhow::Result;
use bald_elf_m68k::{DTP_OFFSET, GOT_SYMBOL, Op, classify};
use bald_input_types::SymbolId;
use bald_output_apply_types::site::Site;

use crate::{ApplyInput, apply, got_slot_kind, is_call};

/// Apply one m68k relocation. A call to a preemptible export of a shared
/// library goes through its PLT entry, so the loader can interpose it.
pub fn apply_site(
    dst: &mut [u8],
    site: Site<'_, '_>,
    err: &dyn Fn(&str) -> anyhow::Error,
) -> Result<()> {
    let layout = site.layout;
    let rtype = site.rela.rtype();
    let offset = site.rela.r_offset as usize;
    let sym_idx = SymbolId::from_u32(site.rela.sym()).index();
    let kind = classify(rtype).and_then(|(op, _)| {
        // GOT32/16/8 against `_GLOBAL_OFFSET_TABLE_` is the GOT's address.
        if op == Op::GotPc && site.obj.sym_name(&site.obj.symbols[sym_idx]) == GOT_SYMBOL {
            None
        } else {
            got_slot_kind(op)
        }
    });
    let got_slot = kind.map(|kind| site.got_slot(kind)).transpose()?;
    apply(
        dst,
        ApplyInput {
            offset,
            rtype,
            symbol: site.call_symbol(is_call(rtype)),
            addend: site.addend,
            place: (site.job.addr + offset as u64) as i64,
            thread_pointer: layout.tp_addr as i64,
            dtp: (layout.tls_vaddr + DTP_OFFSET) as i64,
            got: layout.got_base as i64,
            got_slot,
        },
        err,
    )
}
