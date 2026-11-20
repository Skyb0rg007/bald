//! The branch relocations of a laid-out image that range-extension thunks
//! may serve: each one's site and target, found again in another layout.

use bald_elf_arm::branch::{ThunkTarget, is_thunk_reloc, place_state, thunk_target};
use bald_elf_arm::{R_ARM_CALL, R_ARM_JUMP24, R_ARM_PC24, R_ARM_PLT32};
use bald_elf_types::{R_AARCH64_CALL26, R_AARCH64_JUMP26, R_AARCH64_PLT32, SHF_EXECINSTR};
use bald_got_types::{GotEntry, GotTarget};
use bald_id::NonMaxU32;
use bald_input_types::{FileRef, SymbolId, SymbolValue};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::{DROPPED, EH_FRAME_SEC, MERGE_SEC, Placement};
use bald_layout_types::{DynInfo, Layout};
use bald_resolve_types::{Definition, Resolution};
use bald_veneer_bins::{Call, Origin};
use rayon::prelude::*;

#[derive(Clone, Copy)]
pub struct VeneerLayout<'view, 'link> {
    pub ppc64_thunks: bald_elf_ppc64::ThunkPolicy,
    pub outsecs: &'view [OutputSection],
    pub placements: &'view [&'link mut [Placement]],
    pub values: &'view [&'link [SymbolValue]],
    pub symbol_flags: &'view [&'link [u8]],
    /// A 32-bit ARM link, whose thunks also change state.
    pub arm: Option<bald_elf_arm::branch::BranchContext>,
    /// Resolution distinguishes defined address zero from a weak undefined call.
    pub resolution: Option<&'view Resolution<'link>>,
    /// A ppc64 link, whose calls may need a thunk at any distance too (see
    /// `bald_reloc_scan_ppc64::calls`); the key says which.
    pub ppc64: Option<bald_ppc64_calls::Calls<'view, 'link>>,
    /// A ppc32 link, whose thunks are longer and whose calls may go through
    /// the PLT.
    pub ppc32: Option<bald_reloc_scan_ppc32::calls::Calls<'view, 'link>>,
    /// Imports and shared preemptible exports call their PLT entries; their
    /// veneers must target the same entries even when the symbol address is zero.
    pub shared_plt: Option<SharedPlt<'view, 'link>>,
    /// An executable's zero-valued weak calls can still bind through a PLT.
    pub weak_plt: Option<WeakPlt<'view, 'link>>,
    /// An aarch64 BTI image: a veneer's `br x16` needs a landing pad at its
    /// target (see `bald-veneer-pads`).
    pub bti: bool,
    pub lld: bool,
    /// A planning layout that left eligible locals unvalued (see
    /// `bald_layout_types::SymbolLayout::lazy_locals`).
    pub lazy_locals: Option<bald_layout_local_value::LocalLayout<'view, 'link>>,
}

impl VeneerLayout<'_, '_> {
    pub fn conditional_range(self) -> i64 {
        if self.ppc64.is_some() || self.ppc32.is_some() {
            bald_veneer_bins::PPC64_CONDITIONAL_RANGE
        } else {
            bald_veneer_bins::ARM_CONDITIONAL_RANGE
        }
    }

    /// Keep short veneers in ordinary images. Spans beyond 2 GiB reserve
    /// room for a literal delta, including the possible call-to-stub drift.
    pub fn wide_aarch64(&self, calls: &[Vec<Call>]) -> bool {
        // Execute-only veneers sit in the calls' own sections: another
        // execute-only section (lld's `.plt`) holds no island. Millions of
        // calls, usually none that far: test files in parallel.
        let purecode = |c: &Call| self.lld && self.outsecs[c.out_sec].flags & 0x2000_0000 != 0;
        self.ppc64.is_none()
            && calls.par_iter().any(|calls| calls.iter().any(|c| c.target.abs_diff(c.site) >= 1 << 31 || purecode(c)))
    }

    /// Anchor an insertion independently of provisional script offsets.
    pub fn insertion_anchor(&self, output: OutputSectionId, position: u64) -> Option<(usize, usize, u64)> {
        self.placements
            .iter()
            .enumerate()
            .flat_map(|(file, placements)| {
                placements.iter().enumerate().filter_map(move |(index, p)| {
                    (p.out_sec.output_section() == Some(output) && p.offset <= position)
                        .then_some((p.offset, file, index))
                })
            })
            .max_by_key(|&(offset, _, _)| offset)
            .map(|(offset, file, index)| (file, index, position - offset))
    }

    /// `inputs_end` of each of `outputs`, in one pass over the placements
    /// rather than one per output (Chrome debug arm64: 27 + 11 ms).
    pub fn inputs_ends(&self, files: &[FileRef], outputs: &[OutputSectionId]) -> Vec<u64> {
        let slot = |output: OutputSectionId| outputs.iter().position(|&o| o == output);
        let ends = (self.placements.par_iter().zip(files))
            .fold(
                || vec![None::<u64>; outputs.len()],
                |mut ends, (placements, file)| {
                    for (index, placement) in placements.iter().enumerate() {
                        let Some(at) = placement.out_sec.output_section().and_then(slot) else { continue };
                        let size = file.section_geometry(index).0;
                        if size != 0 {
                            let end = placement.offset + size;
                            ends[at] = Some(ends[at].map_or(end, |e: u64| e.max(end)));
                        }
                    }
                    ends
                },
            )
            .reduce(|| vec![None; outputs.len()], |a, b| a.iter().zip(&b).map(|(&x, &y)| x.max(y)).collect());
        ends.iter().zip(outputs).map(|(end, &output)| end.unwrap_or(self.outsecs[output].size)).collect()
    }

    /// Where the last input section of `output` ends (or the section, with
    /// none): a group after it goes there, ahead of what a script's trailing
    /// commands add (`. = ALIGN(8); _etext = .`), as GNU ld places its stubs.
    pub fn inputs_end(&self, files: &[FileRef], output: OutputSectionId) -> u64 {
        (self.placements.par_iter().zip(files))
            .filter_map(|(placements, file)| {
                (placements.iter().enumerate())
                    .filter(|(index, placement)| {
                        placement.out_sec.output_section() == Some(output) && file.section_geometry(*index).0 != 0
                    })
                    .map(|(index, placement)| placement.offset + file.section_geometry(index).0)
                    .max()
            })
            .max()
            .unwrap_or(self.outsecs[output].size)
    }

    /// The architecture, as a diagnostic names it.
    pub fn arch_name(&self) -> &'static str {
        match (self.arm, &self.ppc32, &self.ppc64) {
            (Some(_), ..) => "ARM",
            (_, Some(_), _) => "ppc32",
            (.., Some(_)) => "ppc64",
            _ => "aarch64",
        }
    }

    /// The last input-section boundary of `output` (or the end of its inputs,
    /// `end`) strictly below `limit`. Planning asks this a few times per group,
    /// so a parallel scan beats collecting and sorting every boundary of a
    /// large section. A boundary off a word (after a Thumb section ending on
    /// a halfword) takes a padded group (see [`group_bytes`]).
    pub fn boundary_below(&self, output: OutputSectionId, limit: u64, end: u64) -> Option<u64> {
        self.placements
            .par_iter()
            .filter_map(|placements| {
                placements
                    .iter()
                    .filter(|placement| placement.out_sec.output_section() == Some(output))
                    .map(|placement| placement.offset)
                    .filter(|&offset| offset < limit)
                    .max()
            })
            .max()
            // After the last section, a Thumb one ending mid-word included: the
            // group starts at the next word, past two bytes of padding.
            .max(Some(end.next_multiple_of(4)).filter(|&end| end < limit))
    }
}

/// The bytes a thunk group of `count` slots of `stride` bytes takes at
/// island-free `position`. ARM thunks start with ARM code, at a word (a
/// section holding them is 8-aligned, as in GNU ld), but an ARM link's
/// Thumb sections may be only 2-byte aligned: a group at a boundary off a
/// word starts at the next one, and 4 bytes in all keep what follows it as
/// aligned as before, where GNU ld's word-aligned stub sections pad.
#[must_use]
pub fn group_bytes(position: u64, count: usize, stride: u64) -> u64 {
    let slots = count as u64 * stride;
    if slots == 0 || position.is_multiple_of(4) { slots } else { slots + 4 }
}

/// Whether another code section shares addresses with `section`, as the
/// members of an OVERLAY do.
#[must_use]
pub fn shares_addresses(outsecs: &[OutputSection], section: &OutputSection) -> bool {
    let code = |s: &&OutputSection| s.flags & SHF_EXECINSTR != 0 && s.size > 0 && !s.is_nobits();
    (outsecs.iter().filter(code)).any(|other| {
        !std::ptr::eq(other, section)
            && other.addr < section.addr + section.size
            && section.addr < other.addr + other.size
    })
}

#[derive(Clone, Copy)]
pub struct SharedPlt<'view, 'link> {
    resolution: &'view Resolution<'link>,
    dynamic: &'view DynInfo,
    shared: bool,
}

impl<'view, 'link> SharedPlt<'view, 'link> {
    /// Dynamic call routing. PPC64 and PPC32 use their own call plans.
    pub fn of(resolution: &'view Resolution<'link>, layout: &'view Layout<'link>) -> Option<Self> {
        let dynamic = layout.dynamic.info.as_ref()?;
        Some(Self { resolution, dynamic, shared: layout.dynamic.shared })
    }

    /// The PLT destination for an import or a shared preemptible export.
    #[inline]
    pub fn entry(&self, outsecs: &[OutputSection], file: usize, global: usize) -> Option<u64> {
        let global = self.resolution.file_globals[file][global];
        // Few globals have PLT entries: ask the small map before reading the
        // (cold, scattered) global for every branch.
        let entry = self.dynamic.plt_addr(outsecs, global)?;
        if !matches!(self.resolution.globals[global.index()].def, Definition::Dynamic { .. })
            && !(self.shared && self.dynamic.metadata.preemptible.contains(&global))
        {
            return None;
        }
        Some(entry)
    }
}

#[derive(Clone, Copy)]
pub struct WeakPlt<'view, 'link> {
    resolution: &'view Resolution<'link>,
    layout: &'view Layout<'link>,
}

impl<'view, 'link> WeakPlt<'view, 'link> {
    pub fn of(resolution: &'view Resolution<'link>, layout: &'view Layout<'link>) -> Option<Self> {
        if !(layout.target.arch.is_aarch64() || layout.target.arch.is_arm()) || layout.dynamic.shared {
            return None;
        }
        layout.dynamic.info.as_ref()?;
        Some(Self { resolution, layout })
    }

    #[cold]
    fn entry(&self, outsecs: &[OutputSection], file: usize, symbol: usize) -> Option<u64> {
        let global = *self.resolution.file_globals.get(file)?.get(symbol)?;
        if !self.resolution.globals.get(global.index())?.is_unbound_weak() {
            return None;
        }
        self.layout.dynamic.info.as_ref()?.plt_addr(outsecs, global)
    }

    fn kept_tlsdesc(&self, file: usize, symbol: usize) -> bool {
        let global = self.resolution.file_globals[file][symbol];
        self.layout.synthetic.got.get(&GotEntry::TlsDesc(GotTarget::Global(global))).is_some()
    }
}

#[inline]
pub fn in_range(site: u64, target: u64, range: i64) -> bool {
    let distance = target as i128 - site as i128;
    distance >= -(range as i128) && distance < range as i128
}

/// Pass each of file `file_idx`'s branches to `push` in relocation order,
/// the order that associates a call with its pessimistic plan after layout
/// changes its address. Neither planning nor routing stores every branch:
/// Chrome has nine million, and keeping them cost 200 MB of writes per pass.
pub fn file_calls(
    files: &[FileRef],
    layout: VeneerLayout<'_, '_>,
    file_idx: usize,
    mut push: impl FnMut(Call),
) -> anyhow::Result<()> {
    let obj = &files[file_idx];
    let calls = &mut push;
    {
        {
            let placements = &layout.placements[file_idx];
            let values = &layout.values[file_idx];
            for (shndx, placement) in placements.iter().enumerate() {
                if placement.out_sec == DROPPED || placement.out_sec == MERGE_SEC || placement.out_sec == EH_FRAME_SEC {
                    continue;
                }
                let out_sec = placement.out_sec.output_section().expect("non-output placements were filtered above");
                let osec = &layout.outsecs[out_sec];
                if osec.flags & SHF_EXECINSTR == 0 {
                    continue;
                }
                let sec_addr = osec.addr + placement.offset;
                if let Some(ppc32) = layout.ppc32 {
                    for rela in obj.relas_for(shndx)? {
                        let rela = &rela;
                        if layout.lld
                            && matches!(
                                rela.rtype(),
                                bald_elf_ppc32::R_PPC_REL14
                                    | bald_elf_ppc32::R_PPC_REL14_BRTAKEN
                                    | bald_elf_ppc32::R_PPC_REL14_BRNTAKEN
                            )
                        {
                            continue;
                        }
                        let Some(addend) = bald_reloc_scan_ppc32::calls::branch_addend(rela) else {
                            continue;
                        };
                        let sym = SymbolId::from_u32(rela.sym()).index();
                        let Some(value) =
                            values.get(sym).and_then(|value| value.get(layout.symbol_flags[file_idx][sym]))
                        else {
                            continue;
                        };
                        if let Some(callee) = ppc32.callee(file_idx, obj, rela, sym, value) {
                            calls(Call {
                                index: 0,
                                out_sec,
                                site: sec_addr + rela.r_offset,
                                target: callee.wrapping_add_signed(addend),
                                origin: if matches!(
                                    rela.rtype(),
                                    bald_elf_ppc32::R_PPC_REL14
                                        | bald_elf_ppc32::R_PPC_REL14_BRTAKEN
                                        | bald_elf_ppc32::R_PPC_REL14_BRNTAKEN
                                ) {
                                    Origin::UNKNOWN_PPC64_SHORT
                                } else {
                                    Origin::UNKNOWN
                                },
                            });
                        }
                    }
                    continue;
                }
                if let Some(ppc64) = layout.ppc64 {
                    ppc64.with_files(files).section_calls(
                        file_idx,
                        obj,
                        obj.relas_for(shndx)?,
                        |at, target, forced, short| {
                            let site = sec_addr + at;
                            calls(Call {
                                index: 0,
                                out_sec,
                                site,
                                target,
                                origin: if short {
                                    Origin::UNKNOWN_PPC64_SHORT
                                } else if forced {
                                    Origin::UNKNOWN_FORCED
                                } else {
                                    Origin::UNKNOWN
                                },
                            })
                        },
                    )?;
                    continue;
                }
                for rela in obj.relas_for(shndx)? {
                    let rela = &rela;
                    let sym = SymbolId::from_u32(rela.sym()).index();
                    let site = sec_addr + rela.r_offset;
                    let Some(arm) = layout.arm else {
                        let plt32 = layout.lld && rela.rtype() == R_AARCH64_PLT32;
                        if !matches!(rela.rtype(), R_AARCH64_CALL26 | R_AARCH64_JUMP26) && !plt32 {
                            continue;
                        }
                        let Some(target) = aarch64_target_raw(layout, obj, file_idx, shndx, sym, rela.r_addend) else {
                            continue;
                        };
                        let origin = (u32::try_from(shndx).ok())
                            .zip(u32::try_from(rela.r_offset).ok())
                            .zip(u32::try_from(sym).ok().and_then(NonMaxU32::new))
                            .zip(i32::try_from(rela.r_addend).ok())
                            .map_or(Origin::UNKNOWN, |(((shndx, at), sym), addend)| Origin::Known {
                                shndx,
                                at,
                                sym,
                                addend,
                            });
                        let (target, origin) =
                            if plt32 { (target, Origin::UNKNOWN_AARCH64_PLT32) } else { (target & !3, origin) };
                        calls(Call { index: 0, out_sec, site, target, origin });
                        continue;
                    };
                    // Data relocations cannot request an ARM thunk or need
                    // instruction-state decoding in the branch planner.
                    if !is_thunk_reloc(rela.rtype()) {
                        continue;
                    }
                    let Some(mut value) =
                        values.get(sym).and_then(|value| value.get(layout.symbol_flags[file_idx][sym]))
                    else {
                        continue;
                    };
                    // An ignored strong LLD branch targets the next instruction,
                    // so it cannot need a range or interworking thunk.
                    if value == 0
                        && layout.lld
                        && sym >= obj.first_global
                        && layout.resolution.is_some_and(|resolution| {
                            let g = resolution.file_globals[file_idx][sym - obj.first_global];
                            let g = &resolution.globals[g.index()];
                            g.is_undefined_weak() && !g.is_unbound_weak()
                        })
                    {
                        continue;
                    }
                    // ARM keeps its pipeline bias for a PLT entry too.
                    let plt = layout.shared_plt.zip(sym.checked_sub(obj.first_global));
                    let plt = plt.and_then(|(plt, at)| plt.entry(layout.outsecs, file_idx, at)).or_else(|| {
                        (value == 0)
                            .then(|| {
                                layout
                                    .weak_plt
                                    .zip(sym.checked_sub(obj.first_global))
                                    .and_then(|(plt, at)| plt.entry(layout.outsecs, file_idx, at))
                            })
                            .flatten()
                    });
                    if let Some(entry) = plt {
                        value = entry;
                    }
                    let place = plt
                        .is_none()
                        .then(|| {
                            bald_arm_symbol_state::place_policy(files, layout.resolution, layout.lld, file_idx, sym)
                        })
                        .flatten()
                        .map(|caller| {
                            let bytes = obj.section_bytes(shndx).unwrap_or_default();
                            let at = rela.r_offset as usize;
                            caller
                                && if obj.big_endian {
                                    place_state::<true>(bytes, at, rela.rtype())
                                } else {
                                    place_state::<false>(bytes, at, rela.rtype())
                                }
                        });
                    let place = if layout.lld && arm.no_blx && rela.rtype() == bald_elf_arm::R_ARM_THM_CALL {
                        None
                    } else {
                        place
                    };
                    let undef_weak = value == 0
                        && sym >= obj.first_global
                        && layout.resolution.is_some_and(|resolution| {
                            let global = resolution.file_globals[file_idx][sym - obj.first_global];
                            resolution.globals[global.index()].is_unbound_weak()
                        });
                    let mut arm = arm;
                    if !arm.shared
                        && undef_weak
                        && matches!(rela.rtype(), bald_elf_arm::R_ARM_TLS_CALL | bald_elf_arm::R_ARM_THM_TLS_CALL)
                    {
                        arm.shared =
                            layout.weak_plt.is_some_and(|weak| weak.kept_tlsdesc(file_idx, sym - obj.first_global));
                    }
                    let Some(target) = thunk_target(arm, rela.rtype(), value, rela.r_addend, place, undef_weak) else {
                        continue;
                    };
                    // Direct untyped branches retain the caller's state. A range
                    // thunk in LLD uses the symbol VA's state instead.
                    let target = match target {
                        ThunkTarget::Branch { dest, forced } if layout.lld && place.is_some() => {
                            ThunkTarget::Branch { dest: (dest & !1) | (value & 1), forced }
                        }
                        ThunkTarget::Branch { .. } | ThunkTarget::TlsDesc => target,
                    }
                    .encode();
                    let wide = matches!(rela.rtype(), R_ARM_CALL | R_ARM_JUMP24 | R_ARM_PC24 | R_ARM_PLT32);
                    calls(Call {
                        index: 0,
                        out_sec,
                        site,
                        target,
                        origin: if wide {
                            Origin::UNKNOWN_WIDE
                        } else if rela.rtype() == bald_elf_arm::R_ARM_THM_JUMP19 {
                            Origin::UNKNOWN_SHORT
                        } else {
                            Origin::UNKNOWN
                        },
                    });
                }
            }
        }
    }
    Ok(())
}

/// Symbol `sym` of file `file_idx`'s value, as assigned, or `None` while
/// deferred. A planning layout that left an eligible input unvalued
/// (`lazy_locals`) answers from its tables: a local is never deferred, and a
/// global's value is its resolved one, deferred only as a zero-valued
/// deferred undefined.
#[inline]
fn symbol_value(layout: VeneerLayout<'_, '_>, obj: &FileRef, file_idx: usize, sym: usize) -> Option<u64> {
    let lazy = match (layout.lazy_locals, layout.resolution) {
        (Some(locals), Some(resolution)) if bald_layout_local_value::eligible(obj) && sym < obj.symbols.len() => {
            Some(if sym < obj.first_global {
                Some(bald_layout_local_value::value(locals, file_idx, obj, sym))
            } else {
                let global = &resolution.globals[resolution.file_globals[file_idx][sym - obj.first_global].index()];
                let deferred = global.value.resolved_value() == 0 && matches!(global.def, Definition::DeferredUndef);
                (!deferred).then(|| global.value.resolved_value())
            })
        }
        _ => None,
    };
    let stored = || layout.values[file_idx].get(sym)?.get(layout.symbol_flags[file_idx][sym]);
    match lazy {
        Some(value) => {
            debug_assert!(!cfg!(debug_assertions) || value == stored());
            value
        }
        None => stored(),
    }
}

/// Where an aarch64 branch of file `file_idx` to its symbol `sym` lands,
/// including the addend when routed through a PLT entry. Low bits are reserved
/// for veneer tags, so normalize the instruction address before tagging it.
#[inline]
pub fn aarch64_target(
    layout: VeneerLayout<'_, '_>,
    obj: &FileRef,
    file_idx: usize,
    section: usize,
    sym: usize,
    addend: i64,
) -> Option<u64> {
    aarch64_target_raw(layout, obj, file_idx, section, sym, addend).map(|target| target & !3)
}

fn aarch64_target_raw(
    layout: VeneerLayout<'_, '_>,
    obj: &FileRef,
    file_idx: usize,
    section: usize,
    sym: usize,
    addend: i64,
) -> Option<u64> {
    let value = symbol_value(layout, obj, file_idx, sym);
    if let Some(shared_plt) = layout.shared_plt
        && sym >= obj.first_global
        && value.is_some()
        && let Some(entry) = shared_plt.entry(layout.outsecs, file_idx, sym - obj.first_global)
    {
        return Some(entry.wrapping_add_signed(addend));
    }
    let value = value?;
    if value == 0
        && sym >= obj.first_global
        && obj.sections.get(section)?.sh_flags & SHF_EXECINSTR != 0
        && let Some(weak_plt) = layout.weak_plt
        && let Some(entry) = weak_plt.entry(layout.outsecs, file_idx, sym - obj.first_global)
    {
        return Some(entry.wrapping_add_signed(addend));
    }
    // Unbound weak branches become NOPs; ignored strong LLD branches
    // target the next instruction. Neither needs a range thunk.
    if value == 0
        && sym >= obj.first_global
        && layout.resolution.is_some_and(|resolution| {
            let global = resolution.file_globals[file_idx][sym - obj.first_global];
            let global = &resolution.globals[global.index()];
            global.is_unbound_weak() || (layout.lld && global.is_undefined_weak())
        })
    {
        return None;
    }
    Some(value.wrapping_add_signed(addend))
}
