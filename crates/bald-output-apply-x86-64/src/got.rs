use anyhow::Result;
use bald_elf_types::R_X86_64_CODE_4_GOTPCRELX;
use bald_elf_types::SHF_EXECINSTR;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};
use bald_reloc_scan::{
    GotReach, GotUse, absolute_global, classify_gotpcrel, gotpcrel_reach, gotpcrel_relaxable,
    rewrite_mov_to_immediate,
};

use crate::{ApplyInput, got_addr_offset, preemptible_plt_target, reloc_err};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    GotPc32,
    GotPc64,
    GotOffset64,
    Got32,
    Got64,
    PltOffset64,
    GotPcRelative,
    /// G + GOT + A - P, never relaxed.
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

    // SAFETY for unchecked stores: apply validated the relocation field before dispatch.
    match kind {
        Kind::GotPc32 => {
            let v = layout.got_addr as i64 + a - p;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_GOTPC32"))?;
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        // Large code model (-mcmodel=large): 64-bit GOT-relative forms, no
        // range check (that is the whole point of the large model).
        Kind::GotPc64 => unsafe {
            write64_at_off(dst, off, (layout.got_addr as i64 + a - p) as u64)
        },
        Kind::GotOffset64 => unsafe {
            write64_at_off(dst, off, (s + a - layout.got_addr as i64) as u64)
        },
        // G + A: the slot's offset from the GOT base, as for `Got64`.
        Kind::Got32 => {
            let v = got_addr_offset(obj, resolution, layout, target)? as i64 + a;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_GOT32"))?;
            unsafe { write32_at_off(dst, off, v as u32) };
        }
        Kind::Got64 => {
            let slot = got_addr_offset(obj, resolution, layout, target)?;
            unsafe { write64_at_off(dst, off, (slot as i64 + a) as u64) };
        }
        Kind::GotPcRelative64 => {
            let slot = layout.got_addr + got_addr_offset(obj, resolution, layout, target)?;
            unsafe { write64_at_off(dst, off, (slot as i64 + a - p) as u64) };
        }
        Kind::PltOffset64 => {
            // L + A - GOT. Even a noncanonical PLT entry is L: weak
            // imports keep S = 0 so address-taking references can still
            // observe the loader's answer. Literals outside code use L too.
            let sv = if s == 0 && !layout.shared {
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
            unsafe { write64_at_off(dst, off, (sv + a - layout.got_addr as i64) as u64) };
        }
        Kind::GotPcRelative => {
            // Must mirror the scan pass: only a target whose address is a
            // link-time constant relative to this code may become lea/direct;
            // imports, undefined-weak symbols, and absolute values in a
            // position-independent image keep the GOT slot. So does a
            // relaxable load out of reach: the layout kept such a target's
            // slot (see bald-got-reach), as the scan keeps an absolute
            // one's outside PIC.
            let global = (sym_idx >= obj.first_global).then(|| {
                let file_globals = &resolution.file_globals[job.section.file().index()];
                layout.global_flags[file_globals[sym_idx - obj.first_global].index()]
            });
            let symbol = &obj.symbols[sym_idx];
            let pic = layout.pie || layout.shared;
            let use_kind = if gotpcrel_relaxable(global, symbol, pic) {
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
            // `--no-relax` keeps every GOT load, as in GNU ld and lld.
            let use_kind = if layout.x86_relax {
                use_kind
            } else {
                GotUse::Slot
            };
            let slot = 'relaxed: {
                match use_kind {
                    GotUse::RelaxMovToLea => {
                        dst[off - 2] = 0x8d;
                        let v = s + a - p;
                        let absolute =
                            !pic && global.map_or_else(|| symbol.is_abs(), absolute_global);
                        if check_i32(v).is_err() || absolute {
                            break 'relaxed !rewrite_out_of_reach(
                                dst,
                                off,
                                rtype,
                                (pic, absolute),
                                (s, a, p),
                            );
                        }
                        unsafe { write32_at_off(dst, off, v as u32) };
                    }
                    GotUse::RelaxCallToDirect => {
                        // One byte keeps the length at 6: GNU ld's `addr32`
                        // prefix unless `-z call-nop` asks for another.
                        let nop = layout.x86_call_nop;
                        let (call, disp, pad, v) = if nop.suffix {
                            (off - 2, off - 1, off + 3, s + a - p + 1)
                        } else {
                            (off - 1, off, off - 2, s + a - p)
                        };
                        if check_i32(v).is_err() {
                            break 'relaxed true;
                        }
                        dst[pad] = nop.byte;
                        dst[call] = 0xe8;
                        unsafe { write32_at_off(dst, disp, v as u32) };
                    }
                    GotUse::Slot => break 'relaxed true,
                }
                false
            };
            if slot {
                let got_entry = layout.got_addr + got_addr_offset(obj, resolution, layout, target)?;
                let v = got_entry as i64 + a - p;
                check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                unsafe { write32_at_off(dst, off, v as u32) };
            }
        }
    }
    Ok(())
}

/// A relaxable `mov` GOT load, its opcode already `lea`'s, of a target out
/// of reach, or of an `absolute` symbol outside PIC: `mov $imm32` where that
/// fits, as in GNU ld, or `lea` for an absolute symbol in reach that does not
/// fit it. False restores the load, for the slot the layout (or, for an
/// absolute target, the scan) kept.
#[cold]
#[inline(never)]
fn rewrite_out_of_reach(
    dst: &mut [u8],
    off: usize,
    rtype: u32,
    (pic, absolute): (bool, bool),
    (s, a, p): (i64, i64, i64),
) -> bool {
    // SAFETY: the original relocation field is still in bounds after opcode rewriting.
    match gotpcrel_reach(GotUse::RelaxMovToLea, pic, absolute, (s, a, p), 0) {
        GotReach::Immediate => {
            rewrite_mov_to_immediate(dst, off, rtype == R_X86_64_CODE_4_GOTPCRELX);
            unsafe { write32_at_off(dst, off, s as u32) };
            true
        }
        GotReach::PcRelative => {
            unsafe { write32_at_off(dst, off, (s + a - p) as u32) };
            true
        }
        GotReach::Slot => {
            dst[off - 2] = 0x8b;
            false
        }
    }
}
