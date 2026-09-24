//! SH-4 relocation application, after mold's `apply_reloc_alloc` for sh4.
//!
//! Every relocation bald carries out writes one 32-bit word. The addend was
//! in that word in the object — SH-4 is RELA in form only — and widening read
//! it into the relocation, so the arithmetic here is the plain `S + A` family.
//!
//! PIC code keeps `.got`'s address (`_GLOBAL_OFFSET_TABLE_`) in `r12` and
//! reaches everything from there: `GOTPC` loads that base PC-relatively,
//! `GOTOFF` is a symbol's distance from it, and `GOT32` and the TLS forms
//! name a GOT slot by its offset from it. Nothing is relaxed.

pub mod site;

use anyhow::Result;
use bald_elf_sh4::{
    R_SH_DIR32, R_SH_GOT32, R_SH_GOTOFF, R_SH_GOTPC, R_SH_NONE, R_SH_PLT32, R_SH_REL32,
    R_SH_TLS_GD_32, R_SH_TLS_IE_32, R_SH_TLS_LD_32, R_SH_TLS_LDO_32, R_SH_TLS_LE_32,
};

/// Values used to apply one SH-4 relocation, in the ELF ABI's notation.
#[derive(Clone, Copy)]
pub struct ApplyInput {
    pub offset: usize,
    pub rtype: u32,
    /// S: for a call through a PLT, the PLT entry.
    pub symbol: i64,
    /// A.
    pub addend: i64,
    /// P.
    pub place: i64,
    /// TP: the thread pointer a TLS block image would have.
    pub thread_pointer: i64,
    /// The start of the TLS block, which DTP-relative offsets count from.
    pub tls_base: i64,
    /// GOT: `.got`'s address.
    pub got: i64,
    /// The address of the GOT slot (or tls_index pair) the type names.
    pub got_slot: Option<u64>,
}

/// Whether the type names a GOT entry, and which kind.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum GotSlot {
    Addr,
    TpOff,
    TlsIndex,
    TlsLdIndex,
}

pub const fn got_slot_kind(rtype: u32) -> Option<GotSlot> {
    match rtype {
        R_SH_GOT32 => Some(GotSlot::Addr),
        R_SH_TLS_IE_32 => Some(GotSlot::TpOff),
        R_SH_TLS_GD_32 => Some(GotSlot::TlsIndex),
        R_SH_TLS_LD_32 => Some(GotSlot::TlsLdIndex),
        _ => None,
    }
}

/// Whether a call relocation, which routes to a PLT entry when it has one.
pub const fn is_call(rtype: u32) -> bool {
    rtype == R_SH_PLT32
}

/// Apply one SH-4 relocation to `dst`, in the target's byte order (`BE`:
/// sh4eb, code and data alike).
pub fn apply<const BE: bool>(
    dst: &mut [u8],
    input: ApplyInput,
    err: &dyn Fn(&str) -> anyhow::Error,
) -> Result<()> {
    let ApplyInput {
        offset,
        rtype,
        symbol: s,
        addend: a,
        place: p,
        thread_pointer: tp,
        tls_base,
        got,
        got_slot,
    } = input;
    if rtype == R_SH_NONE {
        return Ok(());
    }
    let Some(field) = dst.get_mut(offset..offset + 4) else {
        return Err(err("has out-of-bounds offset"));
    };
    let slot = |what: &str| -> Result<i64> {
        got_slot
            .map(|v| v as i64)
            .ok_or_else(|| err(&format!("{what} without a GOT slot")))
    };
    let value = match rtype {
        R_SH_DIR32 => s + a,
        R_SH_REL32 | R_SH_PLT32 => s + a - p,
        // The slot's offset from the GOT base: mold's G.
        R_SH_GOT32 => slot("R_SH_GOT32")? - got,
        R_SH_GOTPC => got + a - p,
        R_SH_GOTOFF => s + a - got,
        R_SH_TLS_GD_32 | R_SH_TLS_LD_32 | R_SH_TLS_IE_32 => slot("a TLS GOT entry")? + a - got,
        R_SH_TLS_LDO_32 => s + a - tls_base,
        R_SH_TLS_LE_32 => s + a - tp,
        other => {
            return Err(bald_error::unsupported(
                err(&format!(
                    "is not supported on sh4 ({})",
                    bald_elf_sh4::rtype_name(other)
                ))
                .to_string(),
            ));
        }
    };
    bald_elf_byteorder::put32::<BE>(field, value as u32);
    Ok(())
}
