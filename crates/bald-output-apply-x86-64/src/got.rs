use anyhow::Result;
use bald_elf::SHF_EXECINSTR;
use bald_input_types::{InputSymbolId, SymbolId};
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};
use bald_reloc_scan::{GotUse, classify_gotpcrel, gotpcrel_relaxable};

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
            let v = layout.got_addr as i64 + a - p;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_GOTPC32"))?;
            write32_at_off(dst, off, v as u32);
        }
        // Large code model (-mcmodel=large): 64-bit GOT-relative forms, no
        // range check (that is the whole point of the large model).
        Kind::GotPc64 => write64_at_off(dst, off, (layout.got_addr as i64 + a - p) as u64),
        Kind::GotOffset64 => write64_at_off(dst, off, (s + a - layout.got_addr as i64) as u64),
        // G + A: the slot's offset from the GOT base, as for `Got64`.
        Kind::Got32 => {
            let v = got_addr_offset(obj, resolution, layout, target)? as i64 + a;
            check_i32(v)
                .map_err(|_| reloc_err(obj, rtype, sym_idx, "out of range for R_X86_64_GOT32"))?;
            write32_at_off(dst, off, v as u32);
        }
        Kind::Got64 => {
            let slot = got_addr_offset(obj, resolution, layout, target)?;
            write64_at_off(dst, off, (slot as i64 + a) as u64);
        }
        Kind::PltOffset64 => {
            // L + A - GOT. L is the PLT entry; a preemptible export in a
            // shared library routes through its PLT, otherwise the symbol's
            // own address (imports already carry their canonical PLT value).
            let sv = preemptible_plt_target(
                s,
                sym_idx,
                obj.first_global,
                resolution.file_globals[job.section.file().index()],
                shared_dyn,
                layout.outsecs,
            );
            write64_at_off(dst, off, (sv + a - layout.got_addr as i64) as u64);
        }
        Kind::GotPcRelative => {
            // Must mirror the scan pass: only a target whose address is a
            // link-time constant relative to this code may become lea/direct;
            // imports, undefined-weak symbols, and absolute values in a
            // position-independent image keep the GOT slot.
            let global = (sym_idx >= obj.first_global).then(|| {
                let file_globals = &resolution.file_globals[job.section.file().index()];
                layout.global_flags[file_globals[sym_idx - obj.first_global].index()]
            });
            let pic = layout.pie || layout.shared;
            let use_kind = if gotpcrel_relaxable(global, &obj.symbols[sym_idx], pic) {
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
            match use_kind {
                GotUse::RelaxMovToLea => {
                    dst[off - 2] = 0x8d;
                    let v = s + a - p;
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                    })?;
                    write32_at_off(dst, off, v as u32);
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
                    dst[pad] = nop.byte;
                    dst[call] = 0xe8;
                    let off = disp;
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                    })?;
                    write32_at_off(dst, off, v as u32);
                }
                GotUse::Slot => {
                    let got_entry =
                        layout.got_addr + got_addr_offset(obj, resolution, layout, target)?;
                    let v = got_entry as i64 + a - p;
                    check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                    write32_at_off(dst, off, v as u32);
                }
            }
        }
    }
    Ok(())
}
