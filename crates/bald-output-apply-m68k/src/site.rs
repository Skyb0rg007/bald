//! The link-state half of applying an m68k relocation: which GOT entry a
//! type names, and whether a call routes through a PLT entry.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_m68k::{DTP_OFFSET, GOT_SYMBOL, Op, classify};
use bald_input_types::{InputSymbolId, ObjectFile, SymbolId};
use bald_layout_types::GotEntry;
use bald_output_apply_types::{DynamicLayout, Job, RelocationLayout};
use bald_reloc::got_target;
use bald_resolve_types::Resolution;

use crate::{ApplyInput, GotSlot, apply, got_slot_kind, is_call};

/// One relocation as the shared apply loop sees it, with S (merge
/// fragments and deferred values resolved) and A already computed.
pub struct Site<'a, 'link> {
    pub job: &'a Job,
    pub obj: &'a ObjectFile<'link>,
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a RelocationLayout<'a, 'link>,
    pub rela: &'a Rela,
    /// Set when linking a shared library.
    pub shared_dyn: Option<&'a DynamicLayout<'a>>,
    pub symbol: i64,
    pub addend: i64,
}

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
    let got_slot = match kind {
        None => None,
        Some(GotSlot::TlsLdIndex) => Some(GotEntry::TlsLdIndex),
        Some(kind) => {
            let id =
                InputSymbolId::new(site.job.section.file(), SymbolId::from_u32(site.rela.sym()));
            let target = got_target(site.obj, site.resolution, id)?;
            Some(match kind {
                GotSlot::Addr => GotEntry::Addr(target),
                GotSlot::TpOff => GotEntry::TpOff(target),
                _ => GotEntry::TlsIndex(target),
            })
        }
    }
    .map(|entry| layout.got_addr + layout.got.offset_of(entry));
    let mut symbol = site.symbol;
    if is_call(rtype)
        && let Some(dynamic) = site.shared_dyn
        && let Some(index) = sym_idx.checked_sub(site.obj.first_global)
    {
        let global = site.resolution.file_globals[site.job.section.file().index()][index];
        if dynamic.preemptible.contains(&global)
            && let Some(address) = dynamic.plt_addr(layout.outsecs, global)
        {
            symbol = address as i64;
        }
    }
    apply(
        dst,
        ApplyInput {
            offset,
            rtype,
            symbol,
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
