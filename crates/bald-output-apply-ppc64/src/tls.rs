//! TLS sequences: relocated as compiled, or rewritten in an executable.
//!
//! The rewrites are GNU ld's and lld's, instruction for instruction:
//!
//! ```text
//! general dynamic               initial exec                 local exec
//! addis r3, r2, x@got@tlsgd@ha  addis r3, r2, x@got@tprel@ha nop
//! addi  r3, r3, x@got@tlsgd@l   ld    r3, x@got@tprel@l(r3)  addis r3, r13, x@tprel@ha
//! bl    __tls_get_addr(x@tlsgd) nop                          nop
//! nop                           add   r3, r3, r13            addi  r3, r3, x@tprel@l
//! ```
//! Local dynamic becomes `addis r3, r13, 0; addi r3, r3, 0x1000` — the
//! address `__tls_get_addr` would have returned for offset 0, which is
//! tp - 0x7000 + 0x8000 — and the DTP-relative accesses after it stay as they
//! are. An initial-exec load followed by an access marked `R_PPC64_TLS`
//! becomes an `addis` from r13 and the access's D-form twin. The Power10
//! PC-relative forms collapse the same way into a `paddi` from r13.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_ppc64::field::{insn, read32, write_ds, write16, write32};
use bald_elf_ppc64::{
    ADD_R3_R3_R13, Abi, NOP, R_PPC64_GOT_TLSGD_PCREL34, R_PPC64_GOT_TLSGD16,
    R_PPC64_GOT_TLSGD16_HA, R_PPC64_GOT_TLSGD16_HI, R_PPC64_GOT_TLSLD_PCREL34, R_PPC64_GOT_TLSLD16,
    R_PPC64_GOT_TLSLD16_HA, R_PPC64_GOT_TLSLD16_HI, R_PPC64_GOT_TPREL_PCREL34,
    R_PPC64_GOT_TPREL16_DS, R_PPC64_GOT_TPREL16_HA, R_PPC64_GOT_TPREL16_HI,
    R_PPC64_GOT_TPREL16_LO_DS, R_PPC64_TLS, ha, hi, lo, tls_d_form,
};
use bald_layout_types::GotEntry;
use bald_reloc_records::Relocations;
use bald_reloc_scan_ppc64::{MarkerSite, TlsForm, marker_site};

use crate::{Section, put34};

const ADDIS_R3_R13: u32 = 0x3c6d_0000;
const ADDI_R3_R3: u32 = 0x3863_0000;
/// `ld r3, 0(rA)`; rA comes from the instruction it replaces.
const LD_R3: u32 = 0xe860_0000;
/// `paddi r3, r13, 0, 0` and `pld r3, 0(0), 1`, prefix word first.
const PADDI_R3_R13: (u32, u32) = (0x0600_0000, 0x386d_0000);
const PLD_R3_PCREL: (u32, u32) = (0x0410_0000, 0xe460_0000);

fn write_prefixed<A: Abi>(dst: &mut [u8], off: usize, (prefix, suffix): (u32, u32)) {
    write32::<A>(dst, off, prefix);
    write32::<A>(dst, off + 4, suffix);
}

pub(crate) fn general_dynamic<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    p: i64,
    form: TlsForm,
) -> Result<()> {
    let off = rela.r_offset as usize;
    let rtype = rela.rtype();
    match form {
        TlsForm::Keep => {
            let slot = s.slot(sym, GotEntry::TlsIndex)?.wrapping_add(rela.r_addend);
            if rtype == R_PPC64_GOT_TLSGD_PCREL34 {
                return put34::<A>(s, dst, off, slot.wrapping_sub(p), rtype, sym);
            }
            put_half::<A>(s, dst, rela, sym, slot.wrapping_sub(s.toc))?;
        }
        TlsForm::InitialExec => {
            let slot = s.slot(sym, GotEntry::TpOff)?;
            match rtype {
                R_PPC64_GOT_TLSGD_PCREL34 => {
                    write_prefixed::<A>(dst, off, PLD_R3_PCREL);
                    put34::<A>(s, dst, off, slot.wrapping_sub(p), rtype, sym)?;
                }
                R_PPC64_GOT_TLSGD16_HA => {
                    s.check_ha(rtype, sym, slot.wrapping_sub(s.toc))?;
                    write16::<A>(dst, off, ha(slot.wrapping_sub(s.toc) as u64));
                }
                _ => {
                    if rtype == R_PPC64_GOT_TLSGD16 {
                        s.check16(rtype, sym, slot.wrapping_sub(s.toc))?;
                    }
                    let ra = read32::<A>(dst, insn(off)) & 0x001f_0000;
                    write32::<A>(dst, insn(off), LD_R3 | ra);
                    write_ds::<A>(dst, off, slot.wrapping_sub(s.toc) as u64);
                }
            }
        }
        TlsForm::LocalExec => {
            let v = s.value_of(rela, sym)?.wrapping_sub(s.tp);
            match rtype {
                R_PPC64_GOT_TLSGD_PCREL34 => {
                    write_prefixed::<A>(dst, off, PADDI_R3_R13);
                    put34::<A>(s, dst, off, v, rtype, sym)?;
                }
                R_PPC64_GOT_TLSGD16_HA => write32::<A>(dst, insn(off), NOP),
                _ => {
                    s.check_ha(rtype, sym, v)?;
                    write32::<A>(dst, insn(off), ADDIS_R3_R13 | u32::from(ha(v as u64)));
                }
            }
        }
    }
    Ok(())
}

/// The marked `bl __tls_get_addr(x@tlsgd)` of a rewritten sequence.
fn gd_call<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    form: TlsForm,
    pcrel: bool,
) -> Result<()> {
    let insn = insn(rela.r_offset as usize);
    match (form, pcrel) {
        (TlsForm::InitialExec, true) => write32::<A>(dst, insn, ADD_R3_R3_R13),
        (TlsForm::InitialExec, false) => {
            write32::<A>(dst, insn, NOP);
            write32::<A>(dst, insn + 4, ADD_R3_R3_R13);
        }
        (_, true) => write32::<A>(dst, insn, NOP),
        (_, false) => {
            let v = s.value_of(rela, sym)?.wrapping_sub(s.tp);
            write32::<A>(dst, insn, NOP);
            write32::<A>(dst, insn + 4, ADDI_R3_R3 | u32::from(lo(v as u64)));
        }
    }
    Ok(())
}

/// The instruction a general-dynamic (`gd`: its rewritten form) or
/// local-dynamic marker `relas[at]` names, in a sequence being rewritten:
/// the call, or an instruction of an inline PLT call to `__tls_get_addr`
/// before its `bctrl` (the `addis`, `ld` or `mtctr`, or a Power10 `pld` of
/// the PLT slot, both its words), which becomes a `nop`.
#[inline(never)]
pub(crate) fn marker<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    relas: &Relocations<'_>,
    at: usize,
    sym: usize,
    gd: Option<TlsForm>,
) -> Result<()> {
    let rela = &relas.at(at);
    match (marker_site(relas, at), gd) {
        (MarkerSite::Call { pcrel }, Some(form)) => gd_call::<A>(s, dst, rela, sym, form, pcrel)?,
        (MarkerSite::Call { pcrel }, None) => ld_call::<A>(dst, rela, pcrel),
        (MarkerSite::InlinePlt { prefixed }, _) => {
            let insn = insn(rela.r_offset as usize);
            write32::<A>(dst, insn, NOP);
            if prefixed {
                write32::<A>(dst, insn + 4, NOP);
            }
        }
    }
    Ok(())
}

pub(crate) fn local_dynamic<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    p: i64,
    form: TlsForm,
) -> Result<()> {
    let off = rela.r_offset as usize;
    let rtype = rela.rtype();
    if form == TlsForm::Keep {
        let slot = s.tld_slot()?.wrapping_add(rela.r_addend);
        if rtype == R_PPC64_GOT_TLSLD_PCREL34 {
            return put34::<A>(s, dst, off, slot.wrapping_sub(p), rtype, sym);
        }
        return put_half::<A>(s, dst, rela, sym, slot.wrapping_sub(s.toc));
    }
    match rtype {
        R_PPC64_GOT_TLSLD_PCREL34 => {
            write_prefixed::<A>(dst, off, (PADDI_R3_R13.0, PADDI_R3_R13.1 | 0x1000));
        }
        R_PPC64_GOT_TLSLD16_HA => write32::<A>(dst, insn(off), NOP),
        _ => write32::<A>(dst, insn(off), ADDIS_R3_R13),
    }
    Ok(())
}

/// The marked `bl __tls_get_addr(x@tlsld)` of a rewritten sequence.
fn ld_call<A: Abi>(dst: &mut [u8], rela: &Rela, pcrel: bool) {
    let insn = insn(rela.r_offset as usize);
    write32::<A>(dst, insn, NOP);
    if !pcrel {
        write32::<A>(dst, insn + 4, ADDI_R3_R3 | 0x1000);
    }
}

pub(crate) fn initial_exec<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    p: i64,
    form: TlsForm,
) -> Result<()> {
    let off = rela.r_offset as usize;
    let rtype = rela.rtype();
    if form == TlsForm::Keep {
        if rtype == R_PPC64_TLS {
            return Ok(());
        }
        let slot = s.slot(sym, GotEntry::TpOff)?.wrapping_add(rela.r_addend);
        if rtype == R_PPC64_GOT_TPREL_PCREL34 {
            return put34::<A>(s, dst, off, slot.wrapping_sub(p), rtype, sym);
        }
        let v = slot.wrapping_sub(s.toc);
        match rtype {
            R_PPC64_GOT_TPREL16_HA => s.check_ha(rtype, sym, v)?,
            R_PPC64_GOT_TPREL16_HI => s.check_hi(rtype, sym, v)?,
            R_PPC64_GOT_TPREL16_DS => s.check16(rtype, sym, v)?,
            _ => {}
        }
        let v = v as u64;
        match rtype {
            R_PPC64_GOT_TPREL16_HA => write16::<A>(dst, off, ha(v)),
            R_PPC64_GOT_TPREL16_HI => write16::<A>(dst, off, hi(v)),
            _ => write_ds::<A>(dst, off, v),
        }
        return Ok(());
    }
    let v = s.value_of(rela, sym)?.wrapping_sub(s.tp);
    match rtype {
        R_PPC64_GOT_TPREL16_HA => write32::<A>(dst, insn(off), NOP),
        R_PPC64_GOT_TPREL16_LO_DS | R_PPC64_GOT_TPREL16_DS => {
            // `ld rt, x@got@tprel@l(ra)` -> `addis rt, r13, x@tprel@ha`
            let rt = read32::<A>(dst, insn(off)) & 0x03e0_0000;
            s.check_ha(rtype, sym, v)?;
            write32::<A>(dst, insn(off), 0x3c0d_0000 | rt | u32::from(ha(v as u64)));
        }
        R_PPC64_GOT_TPREL_PCREL34 => {
            // `pld rt, x@got@tprel@pcrel` -> `paddi rt, r13, x@tprel, 0`
            let rt = read32::<A>(dst, off + 4) & 0x03e0_0000;
            write_prefixed::<A>(dst, off, (0x0600_0000, 0x380d_0000 | rt));
            put34::<A>(s, dst, off, v, rtype, sym)?;
        }
        _ => {
            // R_PPC64_TLS: the access that added r13 to the loaded offset.
            let insn_at = insn(off);
            let pcrel = rela.r_offset & 3 == 1;
            let insn = read32::<A>(dst, insn_at);
            // After a `paddi` the register already holds the address, so an
            // `add rt, ra, r13` only has to move it to rt: `mr rt, ra`, or
            // nothing when they are the same register (lld's rewrite).
            if pcrel && insn >> 26 == 31 && (insn >> 1) & 0x3ff == 266 {
                let (rt, ra) = ((insn >> 21) & 31, (insn >> 16) & 31);
                let mr = 0x7c00_0378 | ra << 21 | rt << 16 | ra << 11;
                write32::<A>(dst, insn_at, if rt == ra { NOP } else { mr });
                return Ok(());
            }
            let Some((op, ds)) = tls_d_form(insn) else {
                return Err(s.err(
                    rtype,
                    sym,
                    &format!("marks an instruction ({insn:#010x}) with no D-form equivalent"),
                ));
            };
            let disp = if pcrel { 0 } else { lo(v as u64) };
            if ds && disp & 3 != 0 {
                return Err(s.err(rtype, sym, "needs a 4-byte aligned offset"));
            }
            write32::<A>(dst, insn_at, op | (insn & 0x03ff_0000) | u32::from(disp));
        }
    }
    Ok(())
}

/// The half a GOT-relative 16-bit TLS form names, `v` being its slot's
/// offset from the TOC pointer, after the check of the field's reach.
fn put_half<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    v: i64,
) -> Result<()> {
    let rtype = rela.rtype();
    let half = match rtype {
        R_PPC64_GOT_TLSGD16_HA | R_PPC64_GOT_TLSLD16_HA => {
            s.check_ha(rtype, sym, v)?;
            ha(v as u64)
        }
        R_PPC64_GOT_TLSGD16_HI | R_PPC64_GOT_TLSLD16_HI => {
            s.check_hi(rtype, sym, v)?;
            hi(v as u64)
        }
        R_PPC64_GOT_TLSGD16 | R_PPC64_GOT_TLSLD16 => {
            s.check16(rtype, sym, v)?;
            lo(v as u64)
        }
        _ => lo(v as u64),
    };
    write16::<A>(dst, rela.r_offset as usize, half);
    Ok(())
}
