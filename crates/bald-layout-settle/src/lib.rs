//! Sizes a layout can only know from its own addresses: `.relr.dyn`'s
//! encoding and the width of `.eh_frame_hdr`'s search table. Each pass
//! sizes them from the one before, as lld's address-dependent loop does,
//! until both fit. A script's ASSERTs are checked against the last.

use anyhow::{Result, bail};
mod unwind;
use bald_elf_types::SHF_ALLOC;
use bald_input_types::FileRef;
use bald_layout_script_types::FragKind;
use bald_layout_types::Layout;
use bald_reloc_records::Relocations;
use bald_resolve_types::Resolution;
pub mod relocations;
pub mod scans;

/// What a layout pass sizes from the pass before.
#[derive(Clone, PartialEq, Eq)]
pub struct SizeHints {
    /// `.relr.dyn`'s size, or zero to estimate it.
    pub relr: u64,
    /// Final output-base residues used by the next dynamic relocation prepass.
    pub relocation_bases: Vec<u8>,
    /// `.eh_frame_hdr` holds 8-byte (sdata8) pointers.
    pub wide_eh_frame_hdr: bool,
    pub auth_relr: bald_aarch64_auth_relr::Hints,
    pub eh_count: Option<usize>,
    pub plt_unwind: bald_plt_unwind_types::Hints,
}

impl SizeHints {
    /// A first pass: estimate `.relr.dyn`, narrow `.eh_frame_hdr`.
    pub const NONE: Self = Self {
        relr: 0,
        relocation_bases: Vec::new(),
        wide_eh_frame_hdr: false,
        auth_relr: bald_aarch64_auth_relr::Hints { bytes: 0, packed: 0, fallback: false },
        eh_count: None,
        plt_unwind: bald_plt_unwind_types::Hints::NONE,
    };
}

const PASSES: usize = 16;

/// Lay out again with `relayout` until `relr` holds `layout`'s relative
/// sites and `.eh_frame_hdr` reaches its addresses, keeping the RELR
/// encoding for output. Growing either can move the other's addresses.
pub fn settle<'link>(
    files: &[FileRef<'link>],
    resolution: &mut Resolution<'link>,
    mut layout: Layout<'link>,
    (relr_enabled, word): (bool, u64),
    mut relayout: impl FnMut(&mut Resolution<'link>, &SizeHints) -> Result<Layout<'link>>,
) -> Result<Layout<'link>> {
    let mut hints = SizeHints::NONE;
    for _ in 0..PASSES {
        let auth = bald_pauth_relr::plan(files, resolution, &layout)?;
        let auth_fits = if let Some(plan) = &auth {
            let state = layout.dynamic.info.as_ref().unwrap().layout.auth_relr.as_ref().unwrap();
            let available = state.section.map_or(0, |id| layout.sections.outsecs[id].size);
            let (next, fits) = state.next_hints(available, plan.words.len() as u64 * 8, plan.packed);
            hints.auth_relr = next;
            fits
        } else {
            true
        };
        let bases = relocation_bases(&layout, word, relr_enabled);
        let relr = relr_enabled.then(|| layout.dynamic.info.as_ref().and_then(|d| d.layout.relr_dyn_sec)).flatten();
        let bases_fit = bases == hints.relocation_bases;
        let mut relr_fits = true;
        let words = match relr {
            Some(relr) => {
                let words = bald_reloc::relr_words(files, resolution, &layout, word)?;
                let size = layout.sections.outsecs[relr].size;
                let needed = words.len() as u64 * word;
                relr_fits = needed <= size;
                hints.relr = if relr_fits { size } else { needed };
                Some(words)
            }
            None => None,
        };
        // Once wide, a table stays wide: the loop cannot oscillate.
        let wide = hints.wide_eh_frame_hdr || wide_eh_frame_hdr(files, &layout)?;
        let count = if unwind::needed(&layout) { unwind::count(files, resolution, &layout)? } else { None };
        let eh_fits = count.is_none_or(|n| n == layout.synthetic.eh.fde_count);
        let plt_unwind = if let (Some(plan), Some(section)) = (&layout.synthetic.eh.generated, layout.synthetic.eh_sec)
        {
            let mut current = Some(plan.as_ref());
            let mut result = hints.plt_unwind;
            while let Some(plan) = current {
                let next = plan.hints(
                    layout.sections.outsecs[section].addr + layout.synthetic.eh.base,
                    layout.sections.outsecs[plan.section].addr,
                );
                result.wide |= next.wide;
                result.bias |= next.bias;
                current = plan.next.as_deref();
            }
            result
        } else {
            hints.plt_unwind
        };
        if relr_fits
            && auth_fits
            && eh_fits
            && bases_fit
            && wide == hints.wide_eh_frame_hdr
            && plt_unwind == hints.plt_unwind
        {
            // Only the settled image's ASSERTs count.
            if let Some(message) = &layout.script.assertion_failure {
                return Err(bald_error::message_bytes(
                    bald_error::ErrorKind::InvalidInvocation,
                    "linker script assertion failed: ",
                    message,
                )
                .into_anyhow());
            }
            layout.relocations.relr = words;
            if let Some(plan) = auth {
                layout.dynamic.info.as_mut().unwrap().layout.auth_relr.as_mut().unwrap().words = Some(plan.words);
            }
            return Ok(layout);
        }
        hints.plt_unwind = plt_unwind;
        hints.wide_eh_frame_hdr = wide;
        hints.eh_count = count;
        hints.relocation_bases = bases;
        layout = relayout(resolution, &hints)?;
    }
    bail!("internal error: .relr.dyn and .eh_frame_hdr sizes did not converge after {PASSES} layouts")
}

/// Whether `.eh_frame_hdr` needs lld's sdata8 table: its `.eh_frame`
/// pointer, or an FDE's address or function, is beyond a signed 32-bit
/// offset from it. Every one lies in an allocated section, so an image
/// spanning less than that needs no look at the FDEs.
pub fn wide_eh_frame_hdr(files: &[FileRef<'_>], layout: &Layout<'_>) -> Result<bool> {
    let synthetic = &layout.synthetic;
    let (Some(eh_sec), Some(hdr_sec)) = (synthetic.eh_sec, synthetic.eh_hdr_sec) else {
        return Ok(false);
    };
    let outsecs = &layout.sections.outsecs;
    let hdr = outsecs[hdr_sec].addr;
    let fits = |address: u64| i32::try_from(address.wrapping_sub(hdr) as i64).is_ok();
    let (low, high) = (outsecs.iter())
        .filter(|section| section.flags & SHF_ALLOC != 0 && section.size != 0)
        .fold((hdr, hdr), |(low, high), section| (low.min(section.addr), high.max(section.addr + section.size)));
    if fits(low) && fits(high.saturating_sub(1)) {
        return Ok(false);
    }
    let wide = || -> Result<bool> {
        if !layout.target.lld {
            bail!(".eh_frame_hdr entry overflow");
        }
        Ok(true)
    };
    let eh = &synthetic.eh;
    let eh_addr = outsecs[eh_sec].addr + eh.base;
    if !fits(eh_addr.wrapping_sub(4)) {
        return wide();
    }
    let mut current = eh.generated.as_deref();
    while let Some(plan) = current {
        if !fits(outsecs[plan.section].addr.wrapping_add(plan.code_offset)) || !fits(eh_addr + plan.fde_offset()) {
            return wide();
        }
        current = plan.next.as_deref();
    }
    let mut sorted = None;
    for frag in eh.frags.iter() {
        let FragKind::Fde { .. } = frag.kind else {
            continue;
        };
        if !fits(eh_addr + frag.out_off) {
            return wide();
        }
        let (file, shndx) = (frag.section.file().index(), frag.section.section().index());
        let obj = &files[file];
        let relas = if eh.unsorted.binary_search(&frag.section).is_ok() {
            if sorted.as_ref().is_none_or(|(id, _)| *id != frag.section) {
                sorted = Some((frag.section, bald_eh_frame::sorted_relas(obj, shndx)?));
            }
            Relocations::Full(sorted.as_ref().map_or(&[], |(_, relas)| relas.as_slice()))
        } else {
            *obj.relas_for(shndx)?
        };
        // The function is pc_begin's target: a section and an offset in it.
        let at = u64::from(frag.in_off) + 8;
        let pc =
            (bald_eh_frame::relas_for_frag(&relas, frag).iter()).find(|rela| rela.r_offset == at).and_then(|rela| {
                let symbol = rela.sym() as usize;
                let section = obj.sym_real_section(symbol)?;
                let placement = layout.sections.placements[file].get(section.index())?;
                let output = placement.out_sec.output_section()?;
                Some(
                    (outsecs[output].addr + placement.offset)
                        .wrapping_add(obj.symbols[symbol].st_value)
                        .wrapping_add_signed(rela.r_addend),
                )
            });
        // An FDE whose function this cannot place is assumed out of reach.
        if !pc.is_some_and(fits) {
            return wide();
        }
    }
    Ok(false)
}

/// Usually every dynamic word's output base is ABI-aligned. Keep that path
/// allocation-free; an odd script VMA carries only its low address bits into
/// the next prepass, including GNU per-input relocation ownership counts.
fn relocation_bases(layout: &Layout<'_>, word: u64, relr_enabled: bool) -> Vec<u8> {
    let unaligned = bald_reloc::unaligned_dynamic_word(layout.target.arch, layout.target.lld, 1, 1);
    if !layout.image.pie || !unaligned && !relr_enabled {
        return Vec::new();
    }
    let mask = if unaligned { word - 1 } else { 1 };
    let sections = &layout.sections.outsecs;
    if sections.iter().all(|section| section.addr & mask == 0) {
        return Vec::new();
    }
    let mut residues = Vec::new();
    for (file, placements) in layout.sections.placements.iter().enumerate() {
        let sites = &layout.relocations.abs64_sites[file];
        for (input, placement) in placements.iter().enumerate() {
            let Some(output) = placement.out_sec.output_section() else { continue };
            let residue = (sections[output].addr & mask) as u8;
            if residue != 0 && sites.binary_search_by_key(&input, |site| site.section().index()).is_ok() {
                if residues.is_empty() {
                    residues.resize(sections.len(), 0);
                }
                residues[output.index()] = residue;
            }
        }
    }
    while residues.last() == Some(&0) {
        residues.pop();
    }
    residues
}
