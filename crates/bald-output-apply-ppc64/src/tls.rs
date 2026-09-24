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
//!
//! Local dynamic becomes `addis r3, r13, 0; addi r3, r3, 0x1000` — the
//! address `__tls_get_addr` would have returned for offset 0, which is
//! tp - 0x7000 + 0x8000 — and the DTP-relative accesses after it stay as they
//! are. An initial-exec load followed by an access marked `R_PPC64_TLS`
//! becomes an `addis` from r13 and the access's D-form twin. The Power10
//! PC-relative forms collapse the same way into a `paddi` from r13.

use anyhow::Result;
use bald_elf_abi::Rela;
use bald_elf_ppc64::*;
use bald_layout_types::GotEntry;
use bald_reloc_scan_ppc64::TlsForm;

use crate::{Section, insn, put34, read16, read32, write16, write32};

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

/// Store the low 16 bits of `v` in the instruction at `off`, as a D-form
/// displacement (`ds` keeps the two bits a DS-form reserves).
fn write_half<A: Abi>(dst: &mut [u8], off: usize, v: u16, ds: bool) {
    let keep = if ds { read16::<A>(dst, off) & 3 } else { 0 };
    write16::<A>(dst, off, keep | if ds { v & 0xfffc } else { v });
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
            let slot = s.slot(sym, GotEntry::TlsIndex)? + rela.r_addend;
            if rtype == R_PPC64_GOT_TLSGD_PCREL34 {
                return put34::<A>(s, dst, off, slot - p, rtype, sym);
            }
            write16::<A>(dst, off, half(rtype, (slot - s.toc) as u64));
        }
        TlsForm::InitialExec => {
            let slot = s.slot(sym, GotEntry::TpOff)?;
            match rtype {
                R_PPC64_GOT_TLSGD_PCREL34 => {
                    write_prefixed::<A>(dst, off, PLD_R3_PCREL);
                    put34::<A>(s, dst, off, slot - p, rtype, sym)?;
                }
                R_PPC64_GOT_TLSGD16_HA => write16::<A>(dst, off, ha((slot - s.toc) as u64)),
                _ => {
                    let ra = read32::<A>(dst, insn(off)) & 0x001f_0000;
                    write32::<A>(dst, insn(off), LD_R3 | ra);
                    write_half::<A>(dst, off, lo((slot - s.toc) as u64), true);
                }
            }
        }
        TlsForm::LocalExec => {
            let v = s.value_of(rela, sym)? - s.tp;
            match rtype {
                R_PPC64_GOT_TLSGD_PCREL34 => {
                    write_prefixed::<A>(dst, off, PADDI_R3_R13);
                    put34::<A>(s, dst, off, v, rtype, sym)?;
                }
                R_PPC64_GOT_TLSGD16_HA => write32::<A>(dst, insn(off), NOP),
                _ => write32::<A>(dst, insn(off), ADDIS_R3_R13 | u32::from(ha(v as u64))),
            }
        }
    }
    Ok(())
}

/// The marked `bl __tls_get_addr(x@tlsgd)` of a rewritten sequence.
pub(crate) fn gd_call<A: Abi>(
    s: &Section<'_, '_>,
    dst: &mut [u8],
    rela: &Rela,
    sym: usize,
    form: TlsForm,
    pcrel: bool,
) -> Result<()> {
    let insn = (rela.r_offset & !3) as usize;
    match (form, pcrel) {
        (TlsForm::InitialExec, true) => write32::<A>(dst, insn, ADD_R3_R3_R13),
        (TlsForm::InitialExec, false) => {
            write32::<A>(dst, insn, NOP);
            write32::<A>(dst, insn + 4, ADD_R3_R3_R13);
        }
        (_, true) => write32::<A>(dst, insn, NOP),
        (_, false) => {
            let v = s.value_of(rela, sym)? - s.tp;
            write32::<A>(dst, insn, NOP);
            write32::<A>(dst, insn + 4, ADDI_R3_R3 | u32::from(lo(v as u64)));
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
        let slot = s.tld_slot() + rela.r_addend;
        if rtype == R_PPC64_GOT_TLSLD_PCREL34 {
            return put34::<A>(s, dst, off, slot - p, rtype, sym);
        }
        write16::<A>(dst, off, half(rtype, (slot - s.toc) as u64));
        return Ok(());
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
pub(crate) fn ld_call<A: Abi>(dst: &mut [u8], rela: &Rela, pcrel: bool) {
    let insn = (rela.r_offset & !3) as usize;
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
        let slot = s.slot(sym, GotEntry::TpOff)? + rela.r_addend;
        if rtype == R_PPC64_GOT_TPREL_PCREL34 {
            return put34::<A>(s, dst, off, slot - p, rtype, sym);
        }
        let v = (slot - s.toc) as u64;
        match rtype {
            R_PPC64_GOT_TPREL16_HA => write16::<A>(dst, off, ha(v)),
            R_PPC64_GOT_TPREL16_HI => write16::<A>(dst, off, hi(v)),
            _ => write_half::<A>(dst, off, lo(v), true),
        }
        return Ok(());
    }
    let v = s.value_of(rela, sym)? - s.tp;
    match rtype {
        R_PPC64_GOT_TPREL16_HA => write32::<A>(dst, insn(off), NOP),
        R_PPC64_GOT_TPREL16_LO_DS | R_PPC64_GOT_TPREL16_DS => {
            // `ld rt, x@got@tprel@l(ra)` -> `addis rt, r13, x@tprel@ha`
            let rt = read32::<A>(dst, insn(off)) & 0x03e0_0000;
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
            let insn_at = (rela.r_offset & !3) as usize;
            let pcrel = rela.r_offset & 3 == 1;
            let insn = read32::<A>(dst, insn_at);
            // After a `paddi` the register already holds the address, so an
            // `add` has nothing left to do.
            if pcrel && insn >> 26 == 31 && (insn >> 1) & 0x3ff == 266 {
                write32::<A>(dst, insn_at, NOP);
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

/// The half a GOT-relative 16-bit TLS form names.
fn half(rtype: u32, v: u64) -> u16 {
    match rtype {
        R_PPC64_GOT_TLSGD16_HA | R_PPC64_GOT_TLSLD16_HA => ha(v),
        R_PPC64_GOT_TLSGD16_HI | R_PPC64_GOT_TLSLD16_HI => hi(v),
        _ => lo(v),
    }
}
