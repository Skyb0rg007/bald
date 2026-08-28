//! Rebuild and relocate ELF exception-frame sections.

use anyhow::{Context, Result, bail};
use bald_elf::{
    Arch, R_386_32, R_386_PC32, R_386_PLT32, R_AARCH64_ABS32, R_AARCH64_ABS64, R_AARCH64_PREL32,
    R_AARCH64_PREL64, R_RISCV_32, R_RISCV_32_PCREL, R_RISCV_64, R_RISCV_ADD8, R_RISCV_ADD16,
    R_RISCV_ADD32, R_RISCV_ADD64, R_RISCV_SET6, R_RISCV_SET8, R_RISCV_SET16, R_RISCV_SET32,
    R_RISCV_SUB6, R_RISCV_SUB8, R_RISCV_SUB16, R_RISCV_SUB32, R_RISCV_SUB64, R_X86_64_32,
    R_X86_64_32S, R_X86_64_64, R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32, rtype_name,
};
use bald_input_cache_state as cache;
use bald_input_types::{FileRef, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_types::EhFrames;
use bald_output_apply_util::{check_i32, write32, write64};

/// riscv in-place label-difference arithmetic used in `.eh_frame` CFI.
#[derive(Clone, Copy)]
enum RvKind {
    Add,
    Sub,
    Set,
    Set6,
    Sub6,
}

/// The relocations that appear in `.eh_frame`, classified by effect so the
/// per-arch type numbers collapse to one apply path.
#[derive(Clone, Copy)]
enum EhReloc {
    Abs64,
    Pc64,
    Pc32,
    Abs32,
    Abs32S,
    /// riscv read-modify-write of `w` bytes (Set6/Sub6 use the low 6 bits of 1).
    Rv(RvKind, usize),
}

impl EhReloc {
    fn width(self) -> usize {
        match self {
            EhReloc::Abs64 | EhReloc::Pc64 => 8,
            EhReloc::Pc32 | EhReloc::Abs32 | EhReloc::Abs32S => 4,
            EhReloc::Rv(_, w) => w,
        }
    }
}

/// Map a target's `.eh_frame` relocation type to its effect. Returns `None` for
/// anything that should not appear there.
fn eh_reloc_kind(arch: Arch, rt: u32) -> Option<EhReloc> {
    Some(match arch {
        Arch::X86_64 => match rt {
            R_X86_64_64 => EhReloc::Abs64,
            R_X86_64_PC64 => EhReloc::Pc64,
            R_X86_64_PC32 | R_X86_64_PLT32 => EhReloc::Pc32,
            R_X86_64_32 => EhReloc::Abs32,
            R_X86_64_32S => EhReloc::Abs32S,
            _ => return None,
        },
        // i386's .eh_frame is PC-relative 32-bit throughout, and an absolute
        // pointer where the CIE says so.
        Arch::X86 => match rt {
            R_386_32 => EhReloc::Abs32,
            R_386_PC32 | R_386_PLT32 => EhReloc::Pc32,
            _ => return None,
        },
        Arch::Aarch64 => match rt {
            R_AARCH64_ABS64 => EhReloc::Abs64,
            R_AARCH64_PREL64 => EhReloc::Pc64,
            R_AARCH64_PREL32 => EhReloc::Pc32,
            R_AARCH64_ABS32 => EhReloc::Abs32S,
            _ => return None,
        },
        Arch::Riscv64 => match rt {
            R_RISCV_64 => EhReloc::Abs64,
            R_RISCV_32 => EhReloc::Abs32,
            R_RISCV_32_PCREL => EhReloc::Pc32,
            R_RISCV_ADD8 => EhReloc::Rv(RvKind::Add, 1),
            R_RISCV_SUB8 => EhReloc::Rv(RvKind::Sub, 1),
            R_RISCV_SET8 => EhReloc::Rv(RvKind::Set, 1),
            R_RISCV_SET6 => EhReloc::Rv(RvKind::Set6, 1),
            R_RISCV_SUB6 => EhReloc::Rv(RvKind::Sub6, 1),
            R_RISCV_ADD16 => EhReloc::Rv(RvKind::Add, 2),
            R_RISCV_SUB16 => EhReloc::Rv(RvKind::Sub, 2),
            R_RISCV_SET16 => EhReloc::Rv(RvKind::Set, 2),
            R_RISCV_ADD32 => EhReloc::Rv(RvKind::Add, 4),
            R_RISCV_SUB32 => EhReloc::Rv(RvKind::Sub, 4),
            R_RISCV_SET32 => EhReloc::Rv(RvKind::Set, 4),
            R_RISCV_ADD64 => EhReloc::Rv(RvKind::Add, 8),
            R_RISCV_SUB64 => EhReloc::Rv(RvKind::Sub, 8),
            _ => return None,
        },
    })
}

#[derive(Clone, Copy)]
pub struct EhLayout<'a, 'link> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub eh: &'a EhFrames,
    pub values: &'a [&'link [SymbolValue]],
}

pub fn write_eh_frame<'link>(
    cache_session: cache::CacheRef<'_>,
    out: &mut [u8],
    files: &[FileRef<'link>],
    layout: EhLayout<'_, 'link>,
) -> Result<()> {
    let Some(eh_sec) = layout.eh_sec else {
        return Ok(());
    };
    let osec = &layout.outsecs[eh_sec.index()];
    let mut fde_table: Vec<(i64, i64)> = Vec::with_capacity(layout.eh.fde_count);
    // Incremental recording: remember where each FDE record landed in the
    // output so a later relink can copy a drifted FDE body (pc_range, CFI
    // deltas) in place.
    let recording = cache::incremental_enabled(cache_session);
    let mut fde_slots: Vec<Vec<(u32, u64)>> = if recording {
        vec![Vec::new(); files.len()]
    } else {
        Vec::new()
    };

    for frag in &layout.eh.frags {
        let obj = &files[frag.section.file().index()];
        let bytes = bald_eh_frame::frag_bytes(files, frag)?;
        let dst_off = (osec.offset + frag.out_off) as usize;
        let frag_addr = osec.addr + frag.out_off;
        out[dst_off..dst_off + bytes.len()].copy_from_slice(bytes);

        let values = &layout.values[frag.section.file().index()];
        for rela in bald_eh_frame::relas_for_frag(obj, frag)? {
            // A relocatable link neutralizes references from discarded
            // COMDAT copies with relocation type zero. NONE is zero on every
            // supported ELF architecture and has no target, width, or effect.
            // Skip it before classification and symbol indexing so Bald can
            // consume its own -r output just as GNU ld can.
            if rela.rtype() == 0 {
                continue;
            }
            // .eh_frame carries the same handful of pointer relocations on every
            // target, but with per-arch type numbers (and the same number means
            // different things across arches), so classify by (arch, type).
            let Some(kind) = eh_reloc_kind(layout.arch, rela.rtype()) else {
                bail!(
                    "{}: unsupported relocation {} in .eh_frame",
                    obj.name,
                    rtype_name(rela.rtype())
                );
            };
            // A malformed object can present relocations whose r_offset falls
            // outside this fragment (relas_for_frag's range narrowing assumes a
            // sorted table); compute the in-fragment position defensively and
            // skip anything that would write out of bounds.
            let rel = match rela.r_offset.checked_sub(frag.in_off as u64) {
                Some(r) if (r as usize) + kind.width() <= bytes.len() => r as usize,
                _ => bail!("{}: .eh_frame relocation offset out of range", obj.name),
            };
            let field = dst_off + rel;
            let s = values[rela.sym() as usize].get().with_context(|| {
                format!("{}: undefined symbol in .eh_frame relocation", obj.name)
            })? as i64;
            let a = rela.r_addend;
            let p = (frag_addr + rel as u64) as i64;
            let checked32 = |v: i64| -> Result<u32> {
                check_i32(v)
                    .map(|_| v as u32)
                    .map_err(|_| anyhow::anyhow!("{}: .eh_frame relocation out of range", obj.name))
            };
            match kind {
                EhReloc::Abs64 => write64(out, field, (s + a) as u64),
                EhReloc::Pc64 => write64(out, field, (s + a - p) as u64),
                EhReloc::Pc32 => write32(out, field, checked32(s + a - p)?),
                EhReloc::Abs32 => write32(out, field, (s + a) as u32),
                EhReloc::Abs32S => write32(out, field, checked32(s + a)?),
                // riscv in-place label-difference arithmetic (ADD/SUB/SET at a
                // byte width; SET6/SUB6 touch only the low 6 bits).
                EhReloc::Rv(kind, w) => {
                    let v = (s + a) as u64;
                    let mut buf = [0u8; 8];
                    buf[..w].copy_from_slice(&out[field..field + w]);
                    let cur = u64::from_le_bytes(buf);
                    let res = match kind {
                        RvKind::Add => cur.wrapping_add(v),
                        RvKind::Sub => cur.wrapping_sub(v),
                        RvKind::Set => v,
                        RvKind::Set6 => (cur & !0x3f) | (v & 0x3f),
                        RvKind::Sub6 => (cur & !0x3f) | (cur.wrapping_sub(v) & 0x3f),
                    };
                    out[field..field + w].copy_from_slice(&res.to_le_bytes()[..w]);
                }
            }
        }

        if let bald_layout_script_types::FragKind::Fde { cie, pc_enc } = frag.kind {
            // Rewrite the CIE pointer: distance from this field back to the
            // (possibly deduplicated, relocated) owning CIE.
            let cie_addr = osec.addr + layout.eh.frags[cie as usize].out_off;
            let delta = (frag_addr + 4) - cie_addr;
            write32(out, dst_off + 4, delta as u32);

            let pc = bald_eh_frame::decode_pc_begin(
                &out[dst_off + 8..dst_off + bytes.len()],
                pc_enc,
                frag_addr + 8,
            )
            .with_context(|| format!("{}: bad FDE", obj.name))?;
            fde_table.push((pc as i64, frag_addr as i64));

            if recording {
                fde_slots[frag.section.file().index()]
                    .push((frag.in_off, osec.offset + frag.out_off));
            }
        }
    }

    if recording {
        for (i, slots) in fde_slots.into_iter().enumerate() {
            if !slots.is_empty() {
                cache::record_fde_slots(cache_session, files[i].name, slots);
            }
        }
    }

    // .eh_frame_hdr: version 1; eh_frame_ptr as pcrel sdata4; fde_count as
    // udata4; table entries as datarel (hdr-relative) sdata4 pairs.
    //
    // There may be no header section: --no-eh-frame-hdr suppresses it while
    // .eh_frame stays. This used to `unwrap()`, and the state it could not
    // express was worse than a panic — an unplaced section has offset 0, so
    // the header bytes went over the ELF magic and the output stopped being
    // an ELF file at all.
    let Some(hdr_sec) = layout.eh_hdr_sec else {
        return Ok(());
    };
    let hdr = &layout.outsecs[hdr_sec.index()];
    let h = hdr.offset as usize;
    out[h] = 1;
    out[h + 1] = 0x1b; // DW_EH_PE_pcrel | sdata4
    out[h + 2] = 0x03; // DW_EH_PE_udata4
    out[h + 3] = 0x3b; // DW_EH_PE_datarel | sdata4
    write32(
        out,
        h + 4,
        (osec.addr as i64 - (hdr.addr as i64 + 4)) as u32,
    );
    write32(out, h + 8, fde_table.len() as u32);
    fde_table.sort_unstable();
    let hdr_addr = hdr.addr as i64;
    for (i, (pc, fde)) in fde_table.iter().enumerate() {
        write32(out, h + 12 + i * 8, (pc - hdr_addr) as u32);
        write32(out, h + 16 + i * 8, (fde - hdr_addr) as u32);
    }
    Ok(())
}
