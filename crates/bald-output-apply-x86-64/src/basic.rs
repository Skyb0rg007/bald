use crate::{ApplyInput, preemptible_plt_target};
use anyhow::Result;
use bald_binary_read::endian::{ByteOrder, Le};
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_util::{check_i32, pc32_value, write32_at_off, write64_at_off};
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
pub(crate) fn apply<const INSPECT: bool>(dst: &mut [u8], input: ApplyInput<'_, '_>, kind: Kind) -> Result<bool> {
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
    // SAFETY for unchecked stores: apply validated the relocation field before dispatch.
    match kind {
        Kind::Absolute64 => {
            let value = if layout.applied_symbolic_word(obj, resolution, job, sym_idx) {
                input.rela.r_addend
            } else {
                s.wrapping_add(a)
            };
            unsafe { write64_at_off(dst, off, value as u64) };
        }
        Kind::PcRelative64 => {
            let mut target = s;
            if !layout.lld
                && let Some(dynamic) = shared_dyn
                && let Some(global) = sym_idx
                    .checked_sub(obj.first_global)
                    .and_then(|index| resolution.file_globals[job.section.file().index()].get(index))
                && dynamic.preemptible.contains(global)
                && resolution.defined_ifunc(layout.files, *global)
                && let Some(address) = dynamic.plt_addr(layout.outsecs, *global)
            {
                target = address as i64;
            }
            unsafe { write64_at_off(dst, off, target.wrapping_add(a).wrapping_sub(p) as u64) };
        }
        Kind::Absolute32 => {
            let v = if layout.symbolic_rela_word(obj, resolution, job, sym_idx) { 0 } else { s.wrapping_add(a) };
            if v as u64 > u32::MAX as u64 {
                input.range_error::<INSPECT>("out of range for R_X86_64_32")?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Signed32 => {
            let v = s.wrapping_add(a);
            if check_i32(v).is_err() {
                input.range_error::<INSPECT>("out of range for R_X86_64_32S")?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::PcRelative32 => {
            if layout.shared
                && !layout.lld
                && rtype == bald_elf_types::R_X86_64_PC32
                && layout.symbolic_rela_word(obj, resolution, job, sym_idx)
                && {
                    let global = resolution.file_globals[job.section.file().index()][sym_idx - obj.first_global];
                    layout.global_flags[global.index()] & bald_reloc_scan::GF_RELAXABLE == 0
                        && !(resolution.globals[global.index()].def.section().is_some_and(|origin| {
                            layout.files[origin.file.index()].symbols[origin.sym.index()].sym_type()
                                == bald_elf_types::STT_GNU_IFUNC
                        }) && shared_dyn.is_some_and(|dynamic| dynamic.plt_addr(layout.outsecs, global).is_some()))
                }
            {
                unsafe { write32_at_off(dst, off, 0) };
                return Ok(false);
            }
            let s = if s == 0 && rtype == bald_elf_types::R_X86_64_PLT32 {
                bald_output_apply_routing::plt_address(obj, resolution, layout, job, sym_idx).unwrap_or(s)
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
                    && bald_output_apply_util::x86_branch_field(input.src, input.rela.r_offset as usize)
                {
                    let redirected = (destination as i64).wrapping_sub(4).wrapping_sub(p);
                    if check_i32(redirected).is_ok() {
                        unsafe { write32_at_off(dst, off, redirected as u32) };
                        return Ok(false);
                    }
                }
            }
            let v = match pc32_value(sv, a, p) {
                Ok(value) => value,
                Err(_) => {
                    input.range_error::<INSPECT>("out of range (target too far)")?;
                    sv.wrapping_add(a).wrapping_sub(p) as u32
                }
            };
            unsafe { write32_at_off(dst, off, v) };
        }
        Kind::Absolute16 => {
            let v = s.wrapping_add(a);
            if !(if layout.lld { -0x8000 } else { -0x1_0000 }..0x1_0000).contains(&v) {
                input.range_error::<INSPECT>("out of range for R_X86_64_16")?;
            }
            Le::put_at(dst, off, v as u16);
        }
        Kind::PcRelative16 => {
            let v = s.wrapping_add(a).wrapping_sub(p);
            let (low, high) = if layout.lld { (-0x8000, 0x8000) } else { (-0x1_0000, 0x1_0000) };
            if !(low..high).contains(&v) {
                input.range_error::<INSPECT>("out of range for R_X86_64_PC16")?;
            }
            Le::put_at(dst, off, v as i16);
        }
        Kind::Absolute8 => {
            let v = s.wrapping_add(a);
            if !(if layout.lld { -0x80 } else { -0x100 }..0x100).contains(&v) {
                input.range_error::<INSPECT>("out of range for R_X86_64_8")?;
            }
            dst[off] = v as u8;
        }
        Kind::PcRelative8 => {
            let v = s.wrapping_add(a).wrapping_sub(p);
            if v < i8::MIN as i64 || v > i8::MAX as i64 {
                input.range_error::<INSPECT>("out of range for R_X86_64_PC8")?;
            }
            dst[off] = v as i8 as u8;
        }
        Kind::Size32 => {
            let v = size(input).map_or(0, |size| (size as i64).wrapping_add(a));
            if bald_output_apply_util::check_word32(v, layout.lld).is_err() {
                input.range_error::<INSPECT>("out of range for R_X86_64_SIZE32")?;
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Size64 => unsafe { write64_at_off(dst, off, size(input).map_or(0, |size| size.wrapping_add_signed(a))) },
    }
    Ok(false)
}
#[inline(always)]
fn size(input: ApplyInput<'_, '_>) -> Option<u64> {
    let section = input.job.section.section().index();
    let symbol = InputSymbolId::new(input.job.section.file(), SymbolId::from_usize_unchecked(input.sym_idx));
    (input.layout).size_in_place(input.obj, input.resolution, section, symbol)
}
