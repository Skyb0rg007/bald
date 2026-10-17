use anyhow::Result;
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};

use bald_input_types::{InputSymbolId, SymbolId};

use crate::{ApplyInput, preemptible_plt_target, reloc_err};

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

    // SAFETY for unchecked stores: apply validated the relocation field before dispatch.
    match kind {
        Kind::Absolute64 => unsafe { write64_at_off(dst, off, s.wrapping_add(a) as u64) },
        Kind::PcRelative64 => unsafe {
            write64_at_off(dst, off, s.wrapping_add(a).wrapping_sub(p) as u64)
        },
        Kind::Absolute32 => {
            let v = s.wrapping_add(a);
            if v as u64 > u32::MAX as u64 {
                return Err(reloc_err(
                    obj,
                    rtype,
                    sym_idx,
                    "out of range for R_X86_64_32",
                ));
            }
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Signed32 => {
            let v = s.wrapping_add(a);
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_32S"))?;
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::PcRelative32 => {
            // With no shared libraries a PLT is unnecessary: calls go
            // straight to the definition. In a shared library, a call to
            // a preemptible export routes through its PLT entry so the
            // loader can interpose it. (Imports already carry their
            // canonical PLT address as their value.)
            let sv = preemptible_plt_target(
                s,
                sym_idx,
                obj.first_global,
                resolution.file_globals[job.section.file().index()],
                shared_dyn,
                layout.outsecs,
            );
            let mut v = sv.wrapping_add(a).wrapping_sub(p);
            // PLT32 denotes an address-insignificant code reference. Preserve
            // PC32 data/address references even when their bytes resemble a jump.
            if rtype == bald_elf_types::R_X86_64_PLT32
                && let Some(routes) = layout.branch_routes
            {
                let section_symbol = obj.symbols[sym_idx].sym_type() == bald_elf_types::STT_SECTION;
                let target = if section_symbol {
                    sv.wrapping_add(a).wrapping_add(4)
                } else {
                    sv
                };
                if let Some(destination) = routes.get(target as u64) {
                    let adjusted = if section_symbol { -4 } else { a };
                    let redirected = (destination as i64).wrapping_add(adjusted).wrapping_sub(p);
                    if check_i32(redirected).is_ok() {
                        v = redirected;
                    }
                }
            }
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range (target too far)"))?;
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Absolute16 => {
            let v = s.wrapping_add(a);
            if !(-0x8000..0x1_0000).contains(&v) {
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
            let v = s.wrapping_add(a).wrapping_sub(p);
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
            let v = s.wrapping_add(a);
            if !(-0x80..0x100).contains(&v) {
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
            let v = s.wrapping_add(a).wrapping_sub(p);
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
        // Z + A, or 0 under the loader's symbolic record (as lld writes).
        // Signed, as in lld: GNU ld takes 32 unsigned bits instead.
        Kind::Size32 => {
            let v = size(input).map_or(0, |size| (size as i64).wrapping_add(a));
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_SIZE32"))?;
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

/// The symbol's size, unless a dynamic record supplies it at load time.
/// The call takes the pieces, not `input`: passing that would make every
/// relocation of the loop build it in memory.
#[inline(always)]
fn size(input: ApplyInput<'_, '_>) -> Option<u64> {
    let section = input.job.section.section().index();
    let symbol = InputSymbolId::new(
        input.job.section.file(),
        SymbolId::from_usize_unchecked(input.sym_idx),
    );
    (input.layout).size_in_place(input.obj, input.resolution, section, symbol)
}
