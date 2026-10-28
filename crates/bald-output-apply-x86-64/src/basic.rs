use crate::{ApplyInput, preemptible_plt_target};
use anyhow::Result;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_util::{check_i32, pc32_value, write32_at_off, write64_at_off};
use bald_output_apply_x86_64_errors::range_error;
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
    Size32,
    Size64,
}
#[inline(always)]
pub(crate) fn apply(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<()> {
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
    if layout.report_errors.is_some()
        && matches!(
            kind,
            Kind::PcRelative32 | Kind::PcRelative64 | Kind::PcRelative16 | Kind::PcRelative8
        )
        && rtype != bald_elf_types::R_X86_64_PLT32
        && layout.shared
        && layout.lld
        && sym_idx.checked_sub(obj.first_global).is_some_and(|index| {
            let global = resolution.file_globals[job.section.file().index()][index];
            layout.global_flags[global.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0
        })
    {
        return Ok(());
    }
    // SAFETY for unchecked stores: apply validated the relocation field before dispatch.
    match kind {
        Kind::Absolute64 => unsafe { write64_at_off(dst, off, s.wrapping_add(a) as u64) },
        Kind::PcRelative64 => unsafe {
            write64_at_off(dst, off, s.wrapping_add(a).wrapping_sub(p) as u64)
        },
        Kind::Absolute32 => {
            let v = if layout.symbolic_rela_word(obj, resolution, job, sym_idx) {
                0
            } else {
                s.wrapping_add(a)
            };
            if v as u64 > u32::MAX as u64 {
                range_error(layout, obj, rtype, sym_idx, "out of range for R_X86_64_32")?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Signed32 => {
            let v = s.wrapping_add(a);
            if check_i32(v).is_err() {
                range_error(layout, obj, rtype, sym_idx, "out of range for R_X86_64_32S")?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::PcRelative32 => {
            if layout.shared
                && !layout.lld
                && rtype == bald_elf_types::R_X86_64_PC32
                && layout.symbolic_rela_word(obj, resolution, job, sym_idx)
            {
                unsafe { write32_at_off(dst, off, 0) };
                return Ok(());
            }
            let s = if s == 0 && rtype == bald_elf_types::R_X86_64_PLT32 {
                bald_output_apply_routing::plt_address(obj, resolution, layout, job, sym_idx)
                    .unwrap_or(s)
            } else {
                s
            };
            let sv = preemptible_plt_target(
                s,
                sym_idx,
                obj.first_global,
                resolution.file_globals[job.section.file().index()],
                shared_dyn,
                layout.outsecs,
            );
            if rtype == bald_elf_types::R_X86_64_PLT32
                && let Some(routes) = input.branch_routes
            {
                // The relocation addend includes the field's -4 bias, even
                // for a named symbol. Only the complete destination can be
                // threaded: f+5 need not execute the jump at f.
                let target = sv.wrapping_add(a).wrapping_add(4);
                if let Some(destination) = routes.get(target as u64)
                    && bald_output_apply_util::x86_branch_field(
                        input.src,
                        input.rela.r_offset as usize,
                    )
                {
                    let redirected = (destination as i64).wrapping_sub(4).wrapping_sub(p);
                    if check_i32(redirected).is_ok() {
                        unsafe { write32_at_off(dst, off, redirected as u32) };
                        return Ok(());
                    }
                }
            }
            let v = match pc32_value(sv, a, p) {
                Ok(value) => value,
                Err(_) => {
                    range_error(layout, obj, rtype, sym_idx, "out of range (target too far)")?;
                    sv.wrapping_add(a).wrapping_sub(p) as u32
                }
            };
            unsafe { write32_at_off(dst, off, v) };
        }
        Kind::Absolute16 => {
            let v = s.wrapping_add(a);
            if !(if layout.lld { -0x8000 } else { -0x1_0000 }..0x1_0000).contains(&v) {
                range_error(layout, obj, rtype, sym_idx, "out of range for R_X86_64_16")?;
            }
            dst[off..off + 2].copy_from_slice(&(v as u16).to_le_bytes());
        }
        Kind::PcRelative16 => {
            let v = s.wrapping_add(a).wrapping_sub(p);
            let (low, high) = if layout.lld {
                (-0x8000, 0x8000)
            } else {
                (-0x1_0000, 0x1_0000)
            };
            if !(low..high).contains(&v) {
                range_error(
                    layout,
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_PC16",
                )?;
            }
            dst[off..off + 2].copy_from_slice(&(v as i16).to_le_bytes());
        }
        Kind::Absolute8 => {
            let v = s.wrapping_add(a);
            if !(if layout.lld { -0x80 } else { -0x100 }..0x100).contains(&v) {
                range_error(layout, obj, rtype, sym_idx, "out of range for R_X86_64_8")?;
            }
            dst[off] = v as u8;
        }
        Kind::PcRelative8 => {
            let v = s.wrapping_add(a).wrapping_sub(p);
            if v < i8::MIN as i64 || v > i8::MAX as i64 {
                range_error(layout, obj, rtype, sym_idx, "out of range for R_X86_64_PC8")?;
            }
            dst[off] = v as i8 as u8;
        }
        Kind::Size32 => {
            let v = size(input).map_or(0, |size| (size as i64).wrapping_add(a));
            if bald_output_apply_util::check_word32(v, layout.lld).is_err() {
                range_error(
                    layout,
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_SIZE32",
                )?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Size64 => unsafe {
            write64_at_off(
                dst,
                off,
                size(input).map_or(0, |size| size.wrapping_add_signed(a)),
            )
        },
    }
    Ok(())
}
#[inline(always)]
fn size(input: ApplyInput<'_, '_>) -> Option<u64> {
    let section = input.job.section.section().index();
    let symbol = InputSymbolId::new(
        input.job.section.file(),
        SymbolId::from_usize_unchecked(input.sym_idx),
    );
    (input.layout).size_in_place(input.obj, input.resolution, section, symbol)
}
