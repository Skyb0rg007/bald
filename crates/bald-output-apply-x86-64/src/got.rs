use crate::{ApplyInput, got_addr_offset, preemptible_plt_target};
use anyhow::Result;
use bald_elf_types::R_X86_64_CODE_4_GOTPCRELX;
use bald_elf_types::SHF_EXECINSTR;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};
use bald_output_apply_x86_64_errors::range_error;
use bald_reloc_scan::{absolute_global, gotpcrel_relaxable};
use bald_x86_got_relax::{GotReach, GotUse, classify_gotpcrel, gotpcrel_reach, rewrite_immediate};
#[derive(Clone, Copy)]
pub(crate) enum Kind {
    GotPc32,
    GotPc64,
    GotOffset64,
    Got32,
    Got64,
    PltOffset64,
    GotPcRelative,
    GotPcRelative64,
}
#[inline(always)]
pub(crate) fn apply(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<()> {
    let ApplyInput {
        job,
        obj,
        resolution,
        layout,
        src,
        rela,
        shared_dyn,
        off,
        rtype,
        sym_idx,
        symbol: s,
        addend: a,
        place: p,
        ..
    } = input;
    let target = InputSymbolId::new(job.section.file(), SymbolId::from_usize_unchecked(sym_idx));
    match kind {
        Kind::GotPc32 => {
            let v = sap(layout.got_base as i64, a, p);
            if check_i32(v).is_err() {
                range_error(
                    layout,
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_GOTPC32",
                )?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::GotPc64 => unsafe {
            write64_at_off(dst, off, sap(layout.got_base as i64, a, p) as u64)
        },
        Kind::GotOffset64 => unsafe {
            write64_at_off(dst, off, sap(s, a, layout.got_base as i64) as u64)
        },
        Kind::Got32 => {
            let v = (layout
                .got_addr
                .wrapping_add(got_addr_offset(obj, resolution, layout, target)?)
                .wrapping_sub(layout.got_base) as i64)
                .wrapping_add(a);
            if check_i32(v).is_err() {
                range_error(
                    layout,
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_GOT32",
                )?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Got64 => {
            let slot = got_addr_offset(obj, resolution, layout, target)?;
            let v = layout
                .got_addr
                .wrapping_add(slot)
                .wrapping_sub(layout.got_base)
                .wrapping_add(a as u64);
            unsafe { write64_at_off(dst, off, v) };
        }
        Kind::GotPcRelative64 => {
            let slot = layout
                .got_addr
                .wrapping_add(got_addr_offset(obj, resolution, layout, target)?);
            unsafe { write64_at_off(dst, off, sap(slot as i64, a, p) as u64) };
        }
        Kind::PltOffset64 => {
            let sv = if s == 0 {
                layout
                    .dynamic
                    .as_ref()
                    .and_then(|dynamic| {
                        let global = sym_idx.checked_sub(obj.first_global).and_then(|index| {
                            resolution.file_globals[job.section.file().index()].get(index)
                        })?;
                        dynamic.plt_addr(layout.outsecs, *global)
                    })
                    .map_or(s, |address| address as i64)
            } else {
                preemptible_plt_target(
                    s,
                    sym_idx,
                    obj.first_global,
                    resolution.file_globals[job.section.file().index()],
                    shared_dyn,
                    layout.outsecs,
                )
            };
            unsafe { write64_at_off(dst, off, sap(sv, a, layout.got_base as i64) as u64) };
        }
        Kind::GotPcRelative => {
            let global = (sym_idx >= obj.first_global).then(|| {
                let file_globals = &resolution.file_globals[job.section.file().index()];
                layout.global_flags[file_globals[sym_idx - obj.first_global].index()]
            });
            let symbol = &obj.symbols[sym_idx];
            let pic = layout.pie || layout.shared;
            let use_kind = if gotpcrel_relaxable(global, symbol, pic, !layout.iplt.keys.is_empty())
            {
                classify_gotpcrel(
                    rtype,
                    src,
                    rela.r_offset,
                    a,
                    obj.sections[job.section.section().index()].sh_flags & SHF_EXECINSTR != 0,
                )
            } else {
                GotUse::Slot
            };
            let use_kind = if layout.x86_relax {
                use_kind
            } else {
                GotUse::Slot
            };
            let slot = 'relaxed: {
                match use_kind {
                    GotUse::RelaxMovToLea | GotUse::RelaxMov32ToLea => {
                        dst[off - 2] = 0x8d;
                        let v = sap(s, a, p);
                        let absolute =
                            !pic && global.map_or_else(|| symbol.is_abs(), absolute_global);
                        if check_i32(v).is_err() || absolute {
                            break 'relaxed !rewrite_out_of_reach(
                                dst,
                                off,
                                rtype,
                                use_kind,
                                (pic, absolute),
                                (s, a, p),
                            );
                        }
                        unsafe { write32_at_off(dst, off, v as u32) };
                    }
                    GotUse::RelaxAluToImmediate => {
                        let absolute = global.map_or_else(|| symbol.is_abs(), absolute_global);
                        if gotpcrel_reach(use_kind, pic, absolute, (s, a, p), 0)
                            != GotReach::Immediate
                        {
                            break 'relaxed true;
                        }
                        rewrite_immediate(dst, off, use_kind, rtype == R_X86_64_CODE_4_GOTPCRELX);
                        unsafe { write32_at_off(dst, off, s as u32) };
                    }
                    GotUse::RelaxCallToDirect => {
                        let nop = layout.x86_call_nop;
                        let (call, disp, pad, v) = if nop.suffix {
                            (off - 2, off - 1, off + 3, sap(s, a, p).wrapping_add(1))
                        } else {
                            (off - 1, off, off - 2, sap(s, a, p))
                        };
                        if check_i32(v).is_err() {
                            break 'relaxed true;
                        }
                        dst[pad] = nop.byte;
                        dst[call] = 0xe8;
                        unsafe { write32_at_off(dst, disp, v as u32) };
                    }
                    GotUse::RelaxJumpToDirect => {
                        let value = sap(s, a, p).wrapping_add(1);
                        if check_i32(value).is_err() {
                            break 'relaxed true;
                        }
                        dst[off - 2] = 0xe9;
                        unsafe { write32_at_off(dst, off - 1, value as u32) };
                        dst[off + 3] = 0x90;
                    }
                    GotUse::Slot => break 'relaxed true,
                }
                false
            };
            if slot {
                let got_entry = layout
                    .got_addr
                    .wrapping_add(got_addr_offset(obj, resolution, layout, target)?);
                let v = sap(got_entry as i64, a, p);
                if check_i32(v).is_err() {
                    range_error(layout, obj, rtype, sym_idx, "GOT out of range")?;
                }
                unsafe { write32_at_off(dst, off, v as u32) };
            }
        }
    }
    Ok(())
}
#[cold]
#[inline(never)]
fn rewrite_out_of_reach(
    dst: &mut [u8],
    off: usize,
    rtype: u32,
    kind: GotUse,
    (pic, absolute): (bool, bool),
    (s, a, p): (i64, i64, i64),
) -> bool {
    match gotpcrel_reach(kind, pic, absolute, (s, a, p), 0) {
        GotReach::Immediate => {
            rewrite_immediate(dst, off, kind, rtype == R_X86_64_CODE_4_GOTPCRELX);
            unsafe { write32_at_off(dst, off, s as u32) };
            true
        }
        GotReach::PcRelative => {
            unsafe { write32_at_off(dst, off, sap(s, a, p) as u32) };
            true
        }
        GotReach::Slot => {
            dst[off - 2] = 0x8b;
            false
        }
    }
}
/// `S + A - P`, wrapping like release builds and the reference linkers.
#[inline(always)]
fn sap(s: i64, a: i64, p: i64) -> i64 {
    s.wrapping_add(a).wrapping_sub(p)
}
