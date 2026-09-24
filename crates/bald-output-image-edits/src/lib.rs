//! Edits made to the written image after the copy and before the build-id
//! digest: `-z rewrite-endbr`, `--no-apply-dynamic-relocs`, 32-bit ARM's
//! unwind index, sorted once it is relocated, and a BE8 image's code, turned
//! little-endian. Any one makes the digest wait for it; a link that needs
//! none pays nothing.

use anyhow::Result;
use rayon::prelude::*;

use bald_elf::{SHF_ALLOC, SHT_NOBITS};
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;

#[derive(Clone, Copy, Default)]
pub struct ImageEdits {
    /// `-z rewrite-endbr`: see `bald_output_endbr`.
    pub rewrite_endbr: bool,
    /// `--no-apply-dynamic-relocs` (riscv64's default): leave zero in every
    /// place a RELA dynamic relocation fills.
    pub clear_dynamic_places: bool,
    /// 32-bit ARM: sort and complete `.ARM.exidx` (see `bald_arm_exidx`).
    pub arm_exidx: bool,
    /// Big-endian ARM: make the BE8 image's code little-endian (see
    /// `bald_arm_be8`).
    pub arm_be8: bool,
}

impl ImageEdits {
    pub fn any(self) -> bool {
        self.rewrite_endbr || self.clear_dynamic_places || self.arm_exidx || self.arm_be8
    }

    /// Edit `out`, the image up to the symbol table.
    pub fn apply(
        self,
        out: &mut [u8],
        files: &[FileRef<'_>],
        resolution: &Resolution<'_>,
        layout: &Layout<'_>,
    ) -> Result<()> {
        if self.rewrite_endbr {
            bald_output_endbr::rewrite_image(out, files, resolution, layout)?;
        }
        if self.clear_dynamic_places {
            clear_dynamic_places(out, layout)?;
        }
        if self.arm_exidx {
            let sections = &layout.sections;
            let big = layout.target.arch.big_endian();
            bald_arm_exidx::finish(out, files, &sections.placements, &sections.outsecs, big)?;
        }
        if self.arm_be8 {
            let sections = &layout.sections;
            bald_arm_be8::swap_code(out, files, &sections.placements, &sections.outsecs);
        }
        Ok(())
    }
}

/// RELA records carry their addends, so the loader never reads the place it
/// fills: the link-time value bald writes there by default is a courtesy to
/// tools that read the file, and the zero mold, and GNU ld on RISC-V, leave
/// instead is what `--no-apply-dynamic-relocs` asks for. Rather than teach
/// every relocation writer about the option, this reads back the records the
/// writers emitted — so it clears exactly the places the loader will fill —
/// and zeroes their targets.
///
/// Left alone: JUMP_SLOT places, whose PLT-stub address is what lazy binding
/// starts from; COPY targets, which are BSS; and RELR places, which RELR
/// cannot describe without their contents.
fn clear_dynamic_places(out: &mut [u8], layout: &Layout<'_>) -> Result<()> {
    let arch = layout.target.arch;
    let outsecs = &layout.sections.outsecs;
    let dynamic = layout.dynamic.info.as_ref().map(|info| &info.layout);
    let tables = [
        dynamic.and_then(|dynamic| dynamic.rela_dyn_sec),
        dynamic.and_then(|dynamic| dynamic.rela_plt_sec),
        layout
            .synthetic
            .ifunc_sections
            .and_then(|ifunc| ifunc.rela_iplt),
    ];
    // File-backed allocated sections by address, to turn a record's address
    // into a file offset.
    let mut spans: Vec<&OutputSection> = outsecs
        .iter()
        .filter(|sec| sec.flags & SHF_ALLOC != 0 && sec.sh_type != SHT_NOBITS && sec.size > 0)
        .collect();
    spans.sort_unstable_by_key(|sec| sec.addr);
    let file_offset = |addr: u64, len: u64| -> Option<usize> {
        let sec = spans[..spans.partition_point(|sec| sec.addr <= addr)].last()?;
        (addr + len <= sec.addr + sec.size).then(|| (sec.offset + (addr - sec.addr)) as usize)
    };
    let skipped = [0, arch.r_jump_slot(), arch.r_copy()];
    let tlsdesc = arch.r_tlsdesc();
    let mut places = Vec::new();
    for table in tables.into_iter().flatten() {
        let table = &outsecs[table.index()];
        let records = &out[table.offset as usize..(table.offset + table.size) as usize];
        places.par_extend(records.par_chunks_exact(24).filter_map(|record| {
            // The tables are already in the target's byte order.
            let word = |at: usize| {
                let bytes = record[at..at + 8].try_into().unwrap_or_default();
                if arch.big_endian() {
                    u64::from_be_bytes(bytes)
                } else {
                    u64::from_le_bytes(bytes)
                }
            };
            let r_type = word(8) as u32;
            if skipped.contains(&r_type) {
                return None;
            }
            // A TLS descriptor is two words: the loader's resolver, and the
            // argument that carries the addend.
            let len = if r_type == tlsdesc { 16 } else { 8 };
            file_offset(word(0), len).map(|at| (at, len as usize))
        }));
    }
    for (at, len) in places {
        out[at..at + len].fill(0);
    }
    Ok(())
}
