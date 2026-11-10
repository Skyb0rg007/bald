//! The link-state half of applying an SH-4 relocation: which GOT entry a
//! type names, and whether a call routes through a PLT entry.

use anyhow::Result;
use bald_output_apply_types::site::Site;

use crate::{ApplyInput, apply, got_slot_kind, is_call};

/// Apply one SH-4 relocation. A call to a preemptible export of a shared
/// library goes through its PLT entry, so the loader can interpose it.
pub fn apply_site<const BE: bool>(
    dst: &mut [u8],
    site: Site<'_, '_>,
    err: &dyn Fn(&str) -> anyhow::Error,
) -> Result<()> {
    let layout = site.layout;
    let rtype = site.rela.rtype();
    let offset = site.rela.r_offset as usize;
    let got_slot = got_slot_kind(rtype).map(|kind| site.got_slot(kind)).transpose()?;
    apply::<BE>(
        dst,
        ApplyInput {
            offset,
            rtype,
            symbol: site.call_symbol(is_call(rtype)),
            addend: site.addend,
            place: (site.job.addr + offset as u64) as i64,
            thread_pointer: layout.tp_addr as i64,
            tls_base: layout.tls_vaddr as i64,
            section_base: site.job.addr as i64,
            got: layout.got_base as i64,
            got_slot,
        },
        err,
    )
}
