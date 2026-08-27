use anyhow::Result;
use bald_elf::SHF_EXECINSTR;
use bald_output_apply_util::{check_i32, write32_at_off, write64_at_off};
use bald_reloc_scan::{GotUse, classify_gotpcrel};

use crate::{ApplyInput, got_addr_offset, preemptible_plt_target, reloc_err};

#[derive(Clone, Copy)]
pub(crate) enum Kind {
    GotPc32,
    GotPc64,
    GotOffset64,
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
        Kind::Got64 => {
            let slot = got_addr_offset(job.section.file().get(), obj, resolution, layout, sym_idx)?;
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
            // Must mirror the scan pass: only relaxable targets (concrete
            // link-time address) may become lea/direct; imports and
            // undefined-weak symbols keep the GOT slot.
            let use_kind = if bald_reloc::gotpcrel_relaxable(
                job.section.file().get(),
                obj,
                resolution,
                layout.dynamic.as_ref().map(|dynamic| dynamic.preemptible),
                rela.sym(),
            ) {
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
                    dst[off - 2] = 0x67; // addr32 prefix keeps the length at 6 bytes
                    dst[off - 1] = 0xe8;
                    let v = s + a - p;
                    check_i32(v).map_err(|_| {
                        reloc_err(obj, rtype, sym_idx, "out of range after GOT relaxation")
                    })?;
                    write32_at_off(dst, off, v as u32);
                }
                GotUse::Slot => {
                    let got_entry = layout.got_addr
                        + got_addr_offset(
                            job.section.file().get(),
                            obj,
                            resolution,
                            layout,
                            sym_idx,
                        )?;
                    let v = got_entry as i64 + a - p;
                    check_i32(v).map_err(|_| reloc_err(obj, rtype, sym_idx, "GOT out of range"))?;
                    write32_at_off(dst, off, v as u32);
                }
            }
        }
    }
    Ok(())
}
