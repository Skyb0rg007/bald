use anyhow::Result;
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};

use crate::{ApplyInput, reloc_err};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    Absolute64,
    PcRelative64,
    Absolute32,
    Signed32,
    PcRelative32,
    Absolute16,
    PcRelative16,
    Absolute8,
    PcRelative8,
}

#[inline(always)]
pub(crate) fn apply(dst: &mut [u8], input: ApplyInput<'_>, kind: Kind) -> Result<()> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        shared_dyn,
        off,
        rtype,
        sym_idx,
        symbol: s,
        addend: a,
        place: p,
        ..
    } = input;

    match kind {
        Kind::Absolute64 => write64_at_off(dst, off, (s + a) as u64),
        Kind::PcRelative64 => write64_at_off(dst, off, (s + a - p) as u64),
        Kind::Absolute32 => {
            let v = s + a;
            if v as u64 > u32::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_32",
                ));
            }
            write32_at_off(dst, off, v as u32);
        }
        Kind::Signed32 => {
            let v = s + a;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_32S"))?;
            write32_at_off(dst, off, v as u32);
        }
        Kind::PcRelative32 => {
            // With no shared libraries a PLT is unnecessary: calls go
            // straight to the definition. In a shared library, a call to
            // a preemptible export routes through its PLT entry so the
            // loader can interpose it. (Imports already carry their
            // canonical PLT address as their value.)
            let mut sv = s;
            if let Some(d) = shared_dyn
                && sym_idx >= obj.first_global
            {
                let gidx = resolution.file_globals[job.file as usize][sym_idx - obj.first_global];
                if d.preemptible.contains(&gidx) && d.plt_map.contains_key(&gidx) {
                    sv = d.plt_addr(&layout.outsecs, gidx) as i64;
                }
            }
            let v = sv + a - p;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range (target too far)"))?;
            write32_at_off(dst, off, v as u32);
        }
        Kind::Absolute16 => {
            let v = s + a;
            if v as u64 > u16::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_16",
                ));
            }
            dst[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes());
        }
        Kind::PcRelative16 => {
            let v = s + a - p;
            if v < i16::MIN as i64 || v > i16::MAX as i64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_PC16",
                ));
            }
            dst[off..off + 2].copy_from_slice(&(v as i16).to_le_bytes());
        }
        Kind::Absolute8 => {
            let v = s + a;
            if v as u64 > u8::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_8",
                ));
            }
            dst[off] = v as u8;
        }
        Kind::PcRelative8 => {
            let v = s + a - p;
            if v < i8::MIN as i64 || v > i8::MAX as i64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_PC8",
                ));
            }
            dst[off] = v as i8 as u8;
        }
    }
    Ok(())
}
