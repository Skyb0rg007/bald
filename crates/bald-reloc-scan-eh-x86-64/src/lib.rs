//! x86-64 unwind demands, including GOT references to local symbols.
use anyhow::Result;
use bald_elf_types::{
    R_X86_64_16, R_X86_64_32, R_X86_64_32S, R_X86_64_64, R_X86_64_GOTPCREL, R_X86_64_PC16,
    R_X86_64_PC32, R_X86_64_PC64, R_X86_64_PLT32,
};
use bald_elf_x86_64::rtype_name;
use bald_error::implementation::message;
use bald_reloc_scan::{GF_BASE_REL, GF_DYNAMIC, GF_INTERPOSABLE, GF_UNDEFINED_WEAK};
use bald_reloc_scan_loop::demands::Demands;
use bald_reloc_scan_loop::{EhField, FileCx, Site, eh_frame_relocation};

// Preserve the batched local-symbol fast path. A GOT relocation, unlike a
// direct FDE pointer, requires a slot even when its target is a local symbol.
#[inline(never)]
pub fn scan(
    cx: &FileCx<'_>,
    shndx: usize,
    out: &mut Demands,
    placements: &[bald_layout_placement::Placement],
) -> Result<()> {
    let relas = cx.obj.relas_for(shndx)?;
    let mut dead = None;
    let mut relative_fields = None;
    let mut lld_dead = None;
    let first_global = cx.obj.first_global as u32;
    for first in (0..relas.len()).step_by(16) {
        let end = (first + 16).min(relas.len());
        let (largest, got) =
            relas
                .slice(first..end)
                .iter()
                .fold((0u32, false), |(largest, got), rela| {
                    (
                        largest.max(rela.sym()),
                        got | (rela.rtype() == R_X86_64_GOTPCREL
                            || cx.common.pic && !cx.common.lld && rela.rtype() == R_X86_64_64),
                    )
                });
        if largest < first_global && !got {
            continue;
        }
        for index in first..end {
            let rela = relas.at(index);
            if cx.common.lld && (rela.sym() >= first_global || rela.rtype() == R_X86_64_GOTPCREL) {
                // These PC fields cannot fail validation or request imports. The writer
                // still prunes dead records, so they need no record-liveness lookup.
                if matches!(field(rela.rtype()), EhField::PcRelative) {
                    let site = Site {
                        cx,
                        shndx,
                        relas,
                        index,
                        rela: &rela,
                        alloc: true,
                    };
                    if site.flags()
                        & (GF_BASE_REL | GF_DYNAMIC | GF_INTERPOSABLE | GF_UNDEFINED_WEAK)
                        == GF_BASE_REL
                    {
                        continue;
                    }
                }
                // Potential diagnostics or GOT demands need the writer's exact liveness.
                let ranges = lld_dead.get_or_insert_with(|| {
                    bald_eh_frame_live::dead_fde_ranges(cx.obj, shndx, relas, |symbol| {
                        cx.common.eh.is_some_and(|eh| {
                            eh.dead_target(cx.common.resolution, cx.file, symbol as u32, true)
                        })
                    })
                });
                let offset = rela.r_offset;
                let at = ranges.partition_point(|range| range.end <= offset);
                if ranges.get(at).is_some_and(|range| range.contains(&offset)) {
                    continue;
                }
            }
            if rela.rtype() == R_X86_64_GOTPCREL {
                if !cx.common.lld {
                    let dead = dead.get_or_insert_with(|| {
                        if cx.common.eh.is_none()
                            && !placements.iter().any(|placement| {
                                placement.out_sec == bald_layout_placement::DROPPED
                            })
                        {
                            return false;
                        }
                        let ranges =
                            bald_eh_frame_live::dead_ranges(cx.obj, shndx, relas, |symbol| {
                                if let Some(eh) = cx.common.eh {
                                    return eh.dead_target(
                                        cx.common.resolution,
                                        cx.file,
                                        symbol as u32,
                                        cx.common.lld,
                                    );
                                }
                                // Without link-wide context only a local target can be proven dead.
                                symbol < cx.obj.first_global
                                    && cx
                                        .obj
                                        .sym_real_section(symbol)
                                        .and_then(|section| placements.get(section.index()))
                                        .is_some_and(|placement| {
                                            placement.out_sec == bald_layout_placement::DROPPED
                                        })
                            });
                        cx.obj
                            .section_bytes(shndx)
                            .is_ok_and(|bytes| bald_eh_frame_live::all_records_dead(bytes, &ranges))
                    });
                    if *dead {
                        continue;
                    }
                }
                if rela.sym() as usize >= cx.obj.symbols.len() {
                    return Err(message(format!(
                        "{}: .eh_frame relocation references bad symbol index {}",
                        cx.obj.name,
                        rela.sym()
                    )));
                }
                out.got_address(&Site {
                    cx,
                    shndx,
                    relas,
                    index,
                    rela: &rela,
                    alloc: true,
                });
            } else if rela.sym() >= first_global
                || cx.common.pic && !cx.common.lld && rela.rtype() == R_X86_64_64
            {
                eh_frame_relocation(
                    cx,
                    shndx,
                    relas,
                    index,
                    (field(rela.rtype()), &mut relative_fields),
                    rtype_name,
                    out,
                )?;
            }
        }
    }
    Ok(())
}

fn field(kind: u32) -> EhField {
    match kind {
        R_X86_64_64 | R_X86_64_32 | R_X86_64_32S | R_X86_64_16 => EhField::Absolute,
        R_X86_64_PC16 | R_X86_64_PC32 | R_X86_64_PLT32 | R_X86_64_PC64 => EhField::PcRelative,
        _ => EhField::Other,
    }
}
