//! Layout of the Cortex-A53 erratum stubs (`--fix-cortex-a53-843419` and
//! `--fix-cortex-a53-835769`).
//!
//! A finished layout is scanned for instructions to move; each one gets an
//! 8-byte stub (see `bald_aarch64_errata`). Stubs are grouped after the
//! last input section of their output section when every site reaches it,
//! which moves no code of that section at all, and otherwise directly after
//! the site's own input section. Groups shift the raw binning before
//! range-extension islands are planned, so thunk planning sees them as
//! ordinary code. Because inserting stubs moves later code, and erratum
//! 843419 depends on page offsets, the caller relays out and scans again
//! until no new site appears. As in lld, a site once patched stays patched,
//! so the set only grows and the fixed point is reached.

use anyhow::Result;
use bald_aarch64_errata::{mapping_symbol, scan_835769, scan_843419};
use bald_aarch64_errata_types::{Errata, Patch, PatchKind, Stm32l4xxFix, Vfp11Fix};
use bald_elf_types::{SHF_EXECINSTR, SHT_PROGBITS};
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_bin_types::Bin;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_placement::Placement;
use bald_layout_types::Layout;
use bald_resolve_types::Resolution;
use rayon::prelude::*;

/// The final layout state the scan reads.
#[derive(Clone, Copy)]
pub struct ErrataLayout<'view, 'link> {
    resolution: &'view Resolution<'link>,
    flags: &'view [u8],
    got: &'view bald_got_types::GotTable,
    got_addr: u64,
    incremental: bool,
    outsecs: &'view [OutputSection],
    placements: &'view [&'link mut [Placement]],
    /// Symbol values and thunk routes, for the Cortex-A8 scan's targets.
    values: &'view [&'link [bald_input_types::SymbolValue]],
    symbol_flags: &'view [&'link [u8]],
    veneer_route: &'view bald_veneer_routes::calls::CallRoutes,
    /// ICF-folded sections share their representative's bytes and address.
    icf_folded: &'view bald_folded_sections::FoldedSections,
    /// Big-endian ARM: input code is BE32.
    big_endian: bool,
    /// Where a call goes through the PLT, for the Cortex-A8 scan: a shared
    /// library's preemptible exports, and the PLT's `(address, size)`.
    shared_plt: Option<bald_veneer_calls::SharedPlt<'view, 'link>>,
    plt: Option<(u64, u64)>,
}

impl<'view, 'link> ErrataLayout<'view, 'link> {
    pub fn of(layout: &'view Layout<'link>, resolution: &'view Resolution<'link>) -> Self {
        let plt = (layout.dynamic.info.as_ref())
            .and_then(|dynamic| dynamic.layout.plt.entries())
            .map(|plt| &layout.sections.outsecs[plt.code])
            .map(|plt| (plt.addr, plt.size));
        Self {
            resolution,
            flags: &layout.relocations.global_flags,
            got: &layout.synthetic.got,
            got_addr: layout.synthetic.got_addr,
            incremental: layout.image.incremental && layout.target.arch.is_aarch64(),
            outsecs: &layout.sections.outsecs,
            placements: &layout.sections.placements,
            values: &layout.symbols.values,
            symbol_flags: &layout.symbols.symbol_flags,
            veneer_route: &layout.relocations.veneer_route,
            icf_folded: &layout.sections.icf_folded,
            big_endian: layout.target.arch.big_endian(),
            shared_plt: bald_veneer_calls::SharedPlt::of(resolution, layout),
            plt,
        }
    }

    /// Whether ICF folded the section away: its representative is scanned.
    fn folded(&self, file: usize, section: usize) -> bool {
        !self.icf_folded.is_empty()
            && self
                .icf_folded
                .contains(&InputSectionId::from_usize_unchecked(file, section))
    }
}

/// One instruction to move, named by input position so it survives layout.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct Site {
    file: u32,
    section: u32,
    offset: u32,
    kind: PatchKind,
}

impl Site {
    fn new(file: usize, section: usize, offset: usize) -> Self {
        Self::of(PatchKind::Moved, file, section, offset)
    }

    fn of(kind: PatchKind, file: usize, section: usize, offset: usize) -> Self {
        Self {
            file: file as u32,
            section: section as u32,
            offset: offset as u32,
            kind,
        }
    }
}

/// Stubs for `sites`, in order, right after the input section `anchor`,
/// ahead of anything a linker script places after it (`_etext = .`), as
/// GNU ld's and lld's stub sections sit among the inputs. `bytes` opens with
/// the padding that word-aligns the first stub after a Thumb section ending
/// on a halfword (see `stub_padding`).
#[derive(Clone)]
struct Group {
    anchor: InputSectionId,
    output: OutputSectionId,
    sites: Vec<Site>,
    bytes: u64,
    start: u64,
    reserved: bool,
}

/// Every site found so far and where its stub goes.
#[derive(Clone, Default)]
pub struct Patches {
    sites: Vec<Site>,
    groups: Vec<Group>,
    /// Erratum 835769 depends on no address; one scan finds every site.
    scanned_835769: bool,
    /// Bytes per stub: AArch64's 8, or the largest 32-bit ARM stub asked
    /// for (Cortex-A8 12, VFP11 8, STM32L4xx 24).
    stub_size: u64,
    /// 32-bit ARM's stubs, whose branches reach less far than AArch64's.
    arm: bool,
}

impl Patches {
    /// Record the sites of `layout` not yet patched. `false` means `layout`
    /// needs no further stub; otherwise `plan` places the stubs. The scan
    /// needs no binning, so a link without a site never keeps one.
    pub fn scan(
        &mut self,
        files: &[FileRef],
        layout: ErrataLayout<'_, '_>,
        errata: Errata,
    ) -> Result<bool> {
        let full = errata.a53_835769 && !self.scanned_835769;
        self.scanned_835769 |= errata.a53_835769;
        self.arm = errata.arm();
        self.stub_size = if errata.ppc_got {
            16
        } else if errata.arm() {
            arm_stub_size(errata)
        } else {
            bald_aarch64_errata::STUB_SIZE
        };
        let found = files
            .par_iter()
            .enumerate()
            .map(|(file, obj)| {
                if errata.ppc_got {
                    Ok(bald_reloc_scan_ppc32::protected::sites(
                        obj,
                        file,
                        layout.resolution,
                        layout.flags,
                        layout.placements[file],
                        |section| layout.folded(file, section),
                    )?
                    .into_iter()
                    .map(|(section, offset, global)| {
                        Site::of(PatchKind::PpcGot(global), file, section, offset)
                    })
                    .collect())
                } else if errata.arm() {
                    let mut sites = Vec::new();
                    if errata.cortex_a8 {
                        sites.extend(scan_file_a8(file, obj, layout)?);
                    }
                    if errata.v4bx_interworking {
                        sites.extend(scan_file_v4bx(file, obj, layout)?);
                    }
                    if errata.vfp11 != Vfp11Fix::None || errata.stm32l4xx != Stm32l4xxFix::None {
                        sites.extend(scan_file_loads(file, obj, layout, errata)?);
                    }
                    Ok(sites)
                } else {
                    scan_file(file, obj, layout, errata.a53_843419, full)
                }
            })
            .collect::<Result<Vec<_>>>()?;
        let known = self.sites.len();
        for site in found.into_iter().flatten() {
            if self.sites[..known].binary_search(&site).is_err() {
                self.sites.push(site);
            }
        }
        if self.sites.len() == known {
            return Ok(false);
        }
        self.sites.sort_unstable();
        self.sites.dedup();
        Ok(true)
    }

    /// Place the stubs of every site found so far. `binned` is the binning
    /// `layout` was built from, before any stubs.
    pub fn plan(
        &mut self,
        files: &[FileRef],
        layout: ErrataLayout<'_, '_>,
        binned: &Bin,
        range: i64,
    ) -> Result<()> {
        let mut sites: Vec<(OutputSectionId, u64, Site)> = Vec::with_capacity(self.sites.len());
        for &site in &self.sites {
            let placement = layout.placements[site.file as usize][site.section as usize];
            let output = placement.out_sec.output_section().ok_or_else(|| {
                bald_error::internal("a Cortex-A53 erratum site left its output section")
            })?;
            let address = layout.outsecs[output].addr + placement.offset + u64::from(site.offset);
            sites.push((output, address, site));
        }
        sites.sort_unstable();
        let mut outputs: Vec<OutputSectionId> = sites.iter().map(|&(output, ..)| output).collect();
        outputs.dedup();
        let last = last_sections(files, layout, &outputs);
        // A stub group at the end must stay well inside the branch range
        // after later layouts move it by other stubs and thunk islands.
        let reach = (range - range / 8).unsigned_abs();
        self.groups.clear();
        // Incremental text already owns padded slots. Place its repairs in
        // that owner's tail so changes do not move another contribution.
        if layout.incremental {
            let mut ordinary = Vec::new();
            for run in sites.chunk_by(|a, b| (a.2.file, a.2.section) == (b.2.file, b.2.section)) {
                let site = run[0].2;
                let (file, section) = (site.file as usize, site.section as usize);
                let size = files[file].section_geometry(section).0;
                let capacity = pool_capacity(files, layout, file, section);
                let used = bald_arithmetic::align_up_pow2(size, 4) - size
                    + run.len() as u64 * self.stub_size;
                let reachable = run.iter().enumerate().all(|(i, &(_, _, site))| {
                    let stub = bald_arithmetic::align_up_pow2(size, 4) + i as u64 * self.stub_size;
                    stub.abs_diff(u64::from(site.offset)) < reach
                });
                if let Some(capacity) =
                    capacity.filter(|&capacity| reachable && used <= capacity - size)
                {
                    self.groups.push(Group {
                        anchor: InputSectionId::from_usize_unchecked(file, section),
                        output: run[0].0,
                        sites: run.iter().map(|&(.., site)| site).collect(),
                        bytes: capacity - size,
                        start: size,
                        reserved: true,
                    });
                } else {
                    ordinary.extend_from_slice(run);
                }
            }
            sites = ordinary;
        }
        for (output, last) in outputs.into_iter().zip(last) {
            let osec = &layout.outsecs[output];
            let padding = |position: u64| stub_padding(osec.align, position);
            let bytes = |count: usize, position: u64| {
                let size = padding(position) + count as u64 * self.stub_size;
                bald_arithmetic::align_up_pow2(size, osec.align.max(4))
            };
            let start = sites.partition_point(|&(o, ..)| o < output);
            let end = sites.partition_point(|&(o, ..)| o <= output);
            let here = &sites[start..end];
            if here.is_empty() {
                continue;
            }
            let (anchor_end, anchor) = last.ok_or_else(|| {
                bald_error::internal("a Cortex-A53 erratum site has no input section after it")
            })?;
            // Nothing but script data and empty sections follows the last
            // input section, so the group at the end needs no padding.
            let (file, section) = (anchor.file().index(), anchor.section().index());
            let anchor_size = files[file].section_geometry(section).0;
            let group_start = pool_capacity(files, layout, file, section).unwrap_or(anchor_size);
            let binned_end = binned.placements[file][section].offset + group_start;
            let size = padding(binned_end) + here.len() as u64 * self.stub_size;
            let tail = osec.addr + anchor_end + (group_start - anchor_size) + size;
            if here
                .iter()
                .all(|&(_, address, _)| tail.abs_diff(address) < reach)
            {
                self.groups.push(Group {
                    anchor,
                    output,
                    sites: here.iter().map(|&(.., site)| site).collect(),
                    bytes: size,
                    start: group_start,
                    reserved: false,
                });
                continue;
            }
            // A section too large for one group puts each site's stub after
            // the section holding the site, padded to keep the alignment of
            // the sections after it.
            for run in here.chunk_by(|a, b| (a.2.file, a.2.section) == (b.2.file, b.2.section)) {
                let site = run[0].2;
                let (file, section) = (site.file as usize, site.section as usize);
                let group_start = pool_capacity(files, layout, file, section)
                    .unwrap_or(files[file].section_geometry(section).0);
                let end = binned.placements[file][section].offset + group_start;
                self.groups.push(Group {
                    anchor: InputSectionId::from_u32(site.file, site.section),
                    output,
                    sites: run.iter().map(|&(.., site)| site).collect(),
                    bytes: bytes(run.len(), end),
                    start: group_start,
                    reserved: false,
                });
            }
        }
        Ok(())
    }

    /// Open each group in the raw binning: later input sections of the
    /// output section move up by the group's size.
    pub fn apply(&self, _files: &[FileRef], bin: &mut Bin) {
        if self.groups.is_empty() {
            return;
        }
        // (output, position, bytes), then per output its positions and the
        // shift after each.
        let mut opened: Vec<(OutputSectionId, u64, u64, bool)> = self
            .groups
            .iter()
            .filter(|group| !group.reserved)
            .map(|group| {
                let (file, section) = (group.anchor.file().index(), group.anchor.section().index());
                let placement = bin.placements[file][section];
                debug_assert_eq!(placement.out_sec.output_section(), Some(group.output));
                let position = placement.offset + group.start;
                // A script body makes room for the group, or replaying it
                // puts the next input section or the trailing data on the
                // stubs, and then sizes the section.
                let scripted = bin.insert_in_script(group.output, position, group.bytes);
                (group.output, position, group.bytes, scripted)
            })
            .collect();
        opened.sort_unstable_by_key(|&(output, position, ..)| (output.get(), position));
        // The section's size, which the replay gives where it made room.
        for &(output, _, bytes, scripted) in &opened {
            if !scripted {
                bin.outsecs.secs[output].size += bytes;
            }
        }
        let mut sections: Vec<(OutputSectionId, Vec<u64>, Vec<u64>)> = Vec::new();
        for (output, position, bytes, _) in opened {
            if sections.last().is_none_or(|(last, ..)| *last != output) {
                sections.push((output, Vec::new(), vec![0]));
            }
            let (_, positions, shifts) = sections.last_mut().unwrap();
            positions.push(position);
            shifts.push(shifts.last().unwrap() + bytes);
        }
        bin.placements.par_iter_mut().for_each(|placements| {
            for placement in placements.iter_mut() {
                let Some(output) = placement.out_sec.output_section() else {
                    continue;
                };
                let Some((_, positions, shifts)) = sections.iter().find(|(o, ..)| *o == output)
                else {
                    continue;
                };
                placement.offset += shifts[positions.partition_point(|&p| p <= placement.offset)];
            }
        });
    }

    /// Starts of patch groups after applying them, before thunk islands move them.
    pub fn stub_starts(
        &self,
        _files: &[FileRef],
        placements: &[&mut [Placement]],
    ) -> Vec<(OutputSectionId, u64)> {
        self.groups
            .iter()
            .map(|group| {
                let (file, section) = (group.anchor.file().index(), group.anchor.section().index());
                let end = placements[file][section].offset + group.start;
                (group.output, bald_arithmetic::align_up_pow2(end, 4))
            })
            .collect()
    }

    /// Where each group's stubs end in `placements`, the binning of a
    /// layout these patches were applied to, by output section. A thunk
    /// group after the last input section goes past the stubs there, as one
    /// at any other boundary follows the stubs before the next input section.
    pub fn stub_ends(
        &self,
        _files: &[FileRef],
        placements: &[&mut [Placement]],
    ) -> Vec<(OutputSectionId, u64)> {
        (self.groups.iter())
            .map(|group| {
                let (file, section) = (group.anchor.file().index(), group.anchor.section().index());
                let end = placements[file][section].offset + group.start;
                (group.output, end + group.bytes)
            })
            .collect()
    }

    /// Final site and stub addresses, sorted by site.
    /// `adr` asks for erratum 843419's ADR form where one reaches.
    pub fn resolve(
        &self,
        _files: &[FileRef],
        layout: ErrataLayout<'_, '_>,
        adr: bool,
    ) -> Result<Vec<Patch>> {
        let mut patches = Vec::with_capacity(self.sites.len());
        for group in &self.groups {
            let (file, section) = (group.anchor.file().index(), group.anchor.section().index());
            let osec = &layout.outsecs[group.output];
            let start = osec.addr + layout.placements[file][section].offset + group.start;
            let mut stub = bald_arithmetic::align_up_pow2(start, 4);
            if stub + group.sites.len() as u64 * self.stub_size > start + group.bytes {
                return Err(bald_error::internal(format!(
                    "erratum stubs at {stub:#x} overrun the room laid out for them"
                )));
            }
            for site in &group.sites {
                let placement = layout.placements[site.file as usize][site.section as usize];
                let address = osec.addr + placement.offset + u64::from(site.offset);
                if matches!(site.kind, PatchKind::PpcGot(_)) {
                    anyhow::ensure!(
                        address.abs_diff(stub) < bald_elf_ppc32::BRANCH_RANGE as u64,
                        "PPC32 protected-data stub at {stub:#x} is out of range of {address:#x}"
                    );
                } else if !self.arm {
                    let distance = stub as i64 - address as i64;
                    if distance.unsigned_abs() >= bald_aarch64_errata::BRANCH_RANGE as u64 {
                        return Err(bald_error::internal(format!(
                            "Cortex-A53 erratum stub at {stub:#x} is out of range of {address:#x}"
                        )));
                    }
                } else if !arm_stub_reaches(site.kind, address, stub, self.stub_size) {
                    return Err(anyhow::anyhow!(
                        "cannot place the {} for {address:#x}: its stub at {stub:#x} is out \
                         of branch range",
                        arm_stub_name(site.kind)
                    ));
                }
                patches.push(Patch {
                    site: address,
                    stub,
                    adr,
                    kind: if let PatchKind::PpcGot(global) = site.kind {
                        let key =
                            bald_got_types::GotEntry::Addr(bald_got_types::GotTarget::global(
                                bald_input_types::GlobalId::from_u32(global),
                            ));
                        PatchKind::PpcGot(u32::try_from(
                            layout.got_addr + layout.got.offset_of(key)?,
                        )?)
                    } else {
                        site.kind
                    },
                    section: group.output.index() as u32,
                });
                stub += self.stub_size;
            }
        }
        patches.sort_unstable_by_key(|patch| patch.site);
        Ok(patches)
    }
}

/// Bytes before the first stub of a group opening `position` bytes into an
/// output section aligned to `align`: stubs are word-aligned code, and a
/// Thumb section may end on a halfword. A section aligned below a word may
/// itself move by less than a word, so it keeps room for any padding;
/// `resolve` aligns the final address within it.
fn stub_padding(align: u64, position: u64) -> u64 {
    if align >= 4 {
        position.wrapping_neg() & 3
    } else {
        3
    }
}

/// Whether a 32-bit ARM stub at `stub` (of `size` bytes) is reached from
/// the site at `site` and reaches back: an ARM `b` both ways for the VFP11
/// and v4bx fixes, a Thumb-2 `b.w` for the others.
fn arm_stub_reaches(kind: PatchKind, site: u64, stub: u64, size: u64) -> bool {
    let reaches: fn(u64, u64) -> bool = match kind {
        PatchKind::PpcGot(_) => return false,
        PatchKind::Vfp11 | PatchKind::V4bx => bald_arm_a8::arm_reaches,
        PatchKind::Moved | PatchKind::Stm32l4xx => |from, to| {
            (-bald_arm_a8::BRANCH_RANGE..bald_arm_a8::BRANCH_RANGE)
                .contains(&(to.wrapping_sub(from + 4) as i64))
        },
    };
    reaches(site, stub) && reaches(stub + size - 4, site + 4)
}

/// What a 32-bit ARM stub is called in a diagnostic.
fn arm_stub_name(kind: PatchKind) -> &'static str {
    match kind {
        PatchKind::PpcGot(_) => "PPC32 protected-data stub",
        PatchKind::Moved => "Cortex-A8 erratum stub",
        PatchKind::V4bx => "--fix-v4bx-interworking glue",
        PatchKind::Vfp11 => "VFP11 erratum veneer",
        PatchKind::Stm32l4xx => "STM32L4xx erratum veneer",
    }
}

/// Per output section, the end offset and identity of the input section
/// ending last.
fn last_sections(
    files: &[FileRef],
    layout: ErrataLayout<'_, '_>,
    outputs: &[OutputSectionId],
) -> Vec<Option<(u64, InputSectionId)>> {
    type Last = Vec<Option<(u64, InputSectionId)>>;
    let merge = |mut left: Last, right: Last| {
        for (left, right) in left.iter_mut().zip(right) {
            if right.is_some_and(|(end, _)| left.is_none_or(|(best, _)| end > best)) {
                *left = right;
            }
        }
        left
    };
    layout
        .placements
        .par_iter()
        .enumerate()
        .map(|(file, placements)| {
            let mut last = vec![None; outputs.len()];
            for (section, placement) in placements.iter().enumerate() {
                let Some(output) = placement.out_sec.output_section() else {
                    continue;
                };
                let Some(slot) = outputs.iter().position(|&o| o == output) else {
                    continue;
                };
                let id = InputSectionId::from_usize_unchecked(file, section);
                let size = files[file].section_geometry(section).0;
                if size == 0 || (!layout.icf_folded.is_empty() && layout.icf_folded.contains(&id)) {
                    continue;
                }
                let end = placement.offset + size;
                if last[slot].is_none_or(|(best, _)| end > best) {
                    last[slot] = Some((end, id));
                }
            }
            last
        })
        .reduce(|| vec![None; outputs.len()], merge)
}

/// Sites in one file: erratum 843419 at the layout's addresses, and with
/// `a53_835769` every erratum 835769 site. Mapping symbols are read only for
/// sections with a candidate, unless every code range is needed.
fn scan_file(
    file: usize,
    obj: FileRef,
    layout: ErrataLayout<'_, '_>,
    a53_843419: bool,
    a53_835769: bool,
) -> Result<Vec<Site>> {
    // (section, ADRP offset, offset to move) before the mapping check.
    let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
    let mut code: Vec<usize> = Vec::new();
    for (section, placement) in layout.placements[file].iter().enumerate() {
        let Some(output) = placement.out_sec.output_section() else {
            continue;
        };
        let osec = &layout.outsecs[output];
        let shdr = &obj.sections[section];
        if osec.flags & SHF_EXECINSTR == 0
            || shdr.sh_type != SHT_PROGBITS
            || shdr.sh_flags & SHF_EXECINSTR == 0
            || layout.folded(file, section)
        {
            continue;
        }
        if a53_843419 {
            let bytes = obj.section_bytes(section)?;
            let address = osec.addr + placement.offset;
            scan_843419(bytes, address, 0, bytes.len(), |adrp, moved| {
                candidates.push((section, adrp, moved));
            });
        }
        if a53_835769 {
            code.push(section);
        }
    }
    if candidates.is_empty() && code.is_empty() {
        return Ok(Vec::new());
    }
    code.extend(candidates.iter().map(|&(section, ..)| section));
    code.sort_unstable();
    code.dedup();
    let ranges = code_ranges(obj, &code)?;
    let within = |section: usize, start: usize, end: usize| {
        let at = ranges.partition_point(|&(s, from, _)| (s, from) <= (section, start));
        at.checked_sub(1)
            .and_then(|at| ranges.get(at))
            .is_some_and(|&(s, from, to)| s == section && from <= start && end <= to)
    };
    let mut sites: Vec<Site> = candidates
        .into_iter()
        .filter(|&(section, adrp, moved)| within(section, adrp, moved + 4))
        .map(|(section, _, moved)| Site::new(file, section, moved))
        .collect();
    if a53_835769 {
        for &(section, start, end) in &ranges {
            let bytes = obj.section_bytes(section)?;
            scan_835769(bytes, start, end, |moved| {
                sites.push(Site::new(file, section, moved))
            });
        }
    }
    Ok(sites)
}

/// The code ranges `(section, start, end)` of `sections` (sorted), sorted,
/// from the `$x`/`$d` mapping symbols as lld reads them: in address order,
/// with repeats of one kind and a leading data symbol dropped. A section
/// without mapping symbols has no code range.
fn code_ranges(obj: FileRef, sections: &[usize]) -> Result<Vec<(usize, usize, usize)>> {
    code_ranges_by(obj, sections, mapping_symbol)
}

/// `code_ranges`, with `mapping` saying which mapping symbols open code.
fn code_ranges_by(
    obj: FileRef,
    sections: &[usize],
    mapping: fn(&[u8]) -> Option<bool>,
) -> Result<Vec<(usize, usize, usize)>> {
    let mut symbols: Vec<(usize, u64, bool)> = Vec::new();
    for (index, symbol) in obj
        .symbols
        .iter()
        .enumerate()
        .take(obj.first_global)
        .skip(1)
    {
        if obj.sym_name_tail(symbol).first() != Some(&b'$') {
            continue;
        }
        let Some(code) = mapping(obj.sym_name(symbol)) else {
            continue;
        };
        let Some(section) = obj.sym_real_section(index) else {
            continue;
        };
        if sections.binary_search(&section.index()).is_ok() {
            symbols.push((section.index(), symbol.st_value, code));
        }
    }
    // Stable: equal addresses keep symbol-table order, as in lld.
    symbols.sort_by_key(|&(section, value, _)| (section, value));
    let mut ranges = Vec::new();
    for run in symbols.chunk_by(|a, b| a.0 == b.0) {
        let section = run[0].0;
        let size = obj.section_bytes(section)?.len();
        let mut kinds: Vec<(u64, bool)> = Vec::with_capacity(run.len());
        for &(_, value, code) in run {
            if kinds.last().is_none_or(|&(_, last)| last != code) {
                kinds.push((value, code));
            }
        }
        let first = usize::from(kinds.first().is_some_and(|&(_, code)| !code));
        for pair in kinds[first..].chunks(2) {
            let start = pair[0].0 as usize;
            let end = pair.get(1).map_or(size, |&(value, _)| value as usize);
            ranges.push((section, start.min(size), end.min(size)));
        }
    }
    Ok(ranges)
}

/// 32-bit ARM's mapping symbols, as the Cortex-A8 scan reads them: `$t`
/// opens Thumb code, `$a` and `$d` close it.
fn thumb_mapping_symbol(name: &[u8]) -> Option<bool> {
    match name {
        [b'$', kind @ (b't' | b'a' | b'd')] => Some(*kind == b't'),
        [b'$', kind @ (b't' | b'a' | b'd'), b'.', ..] => Some(*kind == b't'),
        _ => None,
    }
}

/// Cortex-A8 erratum sites in one file at the layout's addresses: branches
/// in Thumb code that `bald_arm_a8::scan` finds and whose target lies in
/// the page of their first halfword, as GNU ld decides. A branch the plan
/// already sends through a thunk is left alone, as ld leaves one with a
/// stub of its own. A relocated branch's target is where the relocation
/// sends it, a PLT entry (entered through its Thumb stub by `b.w`) for a
/// call the loader may interpose; one under another relocation (a TLS
/// call's) is no branch to its symbol, and left alone.
fn scan_file_a8(file: usize, obj: FileRef, layout: ErrataLayout<'_, '_>) -> Result<Vec<Site>> {
    let mut code = Vec::new();
    for (section, placement) in layout.placements[file].iter().enumerate() {
        let Some(output) = placement.out_sec.output_section() else {
            continue;
        };
        let shdr = &obj.sections[section];
        if layout.outsecs[output].flags & SHF_EXECINSTR != 0
            && shdr.sh_type == SHT_PROGBITS
            && shdr.sh_flags & SHF_EXECINSTR != 0
            && !layout.folded(file, section)
        {
            code.push(section);
        }
    }
    let mut sites = Vec::new();
    if code.is_empty() {
        return Ok(sites);
    }
    let ranges = code_ranges_by(obj, &code, thumb_mapping_symbol)?;
    for &(section, start, end) in &ranges {
        let placement = layout.placements[file][section];
        let Some(output) = placement.out_sec.output_section() else {
            continue;
        };
        let osec = &layout.outsecs[output];
        let base = osec.addr + placement.offset;
        let bytes = obj.section_bytes(section)?;
        let relocations = obj.relas_for(section)?;
        let big = layout.big_endian;
        bald_arm_a8::scan(bytes, base, (start, end), big, |offset| {
            let site = base + offset as u64;
            let at = || (osec.offset + placement.offset + offset as u64).get();
            if layout.veneer_route.get_at(site, at).is_some() {
                return;
            }
            let insn = bald_arm_a8::thumb32(bytes, offset, big);
            // A relocated branch goes to its symbol (the addend carries the
            // pipeline bias); a resolved one to what it encodes.
            let target = match relocations
                .iter()
                .find(|rela| rela.r_offset == offset as u64)
            {
                Some(rela) => {
                    use bald_elf_arm::{R_ARM_THM_CALL, R_ARM_THM_JUMP19, R_ARM_THM_JUMP24};
                    const R_ARM_THM_XPC22: u32 = 16;
                    let rtype = rela.rtype();
                    if !matches!(
                        rtype,
                        R_ARM_THM_CALL | R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19 | R_ARM_THM_XPC22
                    ) {
                        return;
                    }
                    let sym = rela.sym() as usize;
                    let Some(mut value) = layout.values[file]
                        .get(sym)
                        .and_then(|v| v.get(layout.symbol_flags[file][sym]))
                    else {
                        return;
                    };
                    if let Some(plt) = layout.shared_plt
                        && sym >= obj.first_global
                        && let Some(entry) = plt.entry(layout.outsecs, file, sym - obj.first_global)
                    {
                        value = entry;
                    }
                    // Thumb branches enter a PLT entry through its Thumb
                    // stub, as the writer sends them.
                    if matches!(rtype, R_ARM_THM_JUMP24 | R_ARM_THM_JUMP19)
                        && layout
                            .plt
                            .is_some_and(|(at, size)| value.wrapping_sub(at) < size)
                    {
                        value -= 4;
                    }
                    value.wrapping_add_signed(rela.r_addend).wrapping_add(4) & !1
                }
                None => match bald_arm_a8::decode(insn, site) {
                    Some((_, target)) => target,
                    None => return,
                },
            };
            if site & !0xfff == target & !0xfff {
                sites.push(Site::new(file, section, offset));
            }
        });
    }
    Ok(sites)
}

/// The errata a link asks to fix, and its `--[no-]fix-cortex-a8`: none in
/// a relocatable link.
pub fn requested(
    relocatable: bool,
    errata: Errata,
    cortex_a8: Option<bool>,
) -> (Errata, Option<bool>) {
    if relocatable {
        (Errata::default(), Some(false))
    } else {
        (errata, cortex_a8)
    }
}

/// The errata a layout of `arch` keeps the binning for. 32-bit ARM's
/// Cortex-A8 fix may depend on the merged attributes, known only once laid
/// out, so it counts unless it is off.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn selected(
    (arch, dsos, resolution): (
        bald_elf_types::Arch,
        &[bald_dynamic::SharedObject<'_>],
        &Resolution<'_>,
    ),
    errata: Errata,
    cortex_a8: Option<bool>,
) -> Errata {
    use bald_elf_types::Arch;
    match arch {
        Arch::Ppc32 => Errata {
            ppc_got: errata.ppc_got && bald_reloc_scan_ppc32::protected::needed(dsos, resolution),
            ..Errata::default()
        },
        Arch::Aarch64 | Arch::Aarch64Be => errata,
        Arch::Arm | Arch::ArmBe => Errata {
            cortex_a8: cortex_a8 != Some(false),
            v4bx_interworking: errata.v4bx_interworking,
            vfp11: errata.vfp11,
            stm32l4xx: errata.stm32l4xx,
            ..Errata::default()
        },
        _ => Errata::default(),
    }
}

/// `selected`, once the layout says whether the image is ARMv7-A: GNU ld's
/// default fixes the Cortex-A8 erratum only there.
pub fn settled(errata: Errata, cortex_a8: Option<bool>, v7a: bool) -> Errata {
    Errata {
        cortex_a8: errata.cortex_a8 && cortex_a8.unwrap_or(v7a),
        ..errata
    }
}

/// How far a stub may be from its site: a Thumb-2 `b.w` for the Cortex-A8
/// fix, else the target's branch.
pub fn stub_range(errata: Errata, branch_range: i64) -> i64 {
    if errata.ppc_got {
        bald_elf_ppc32::BRANCH_RANGE
    } else if errata.arm() {
        bald_arm_a8::BRANCH_RANGE
    } else {
        branch_range
    }
}

/// `--fix-v4bx-interworking` sites in one file: each R_ARM_V4BX marking a
/// `bx` other than `bx pc` (which needs no glue).
fn scan_file_v4bx(file: usize, obj: FileRef, layout: ErrataLayout<'_, '_>) -> Result<Vec<Site>> {
    const R_ARM_V4BX: u32 = 40;
    let mut sites = Vec::new();
    for (section, placement) in layout.placements[file].iter().enumerate() {
        if placement.out_sec.output_section().is_none()
            || obj.sections[section].sh_flags & SHF_EXECINSTR == 0
            || layout.folded(file, section)
        {
            continue;
        }
        let relocations = obj.relas_for(section)?;
        if !relocations.iter().any(|rela| rela.rtype() == R_ARM_V4BX) {
            continue;
        }
        let bytes = obj.section_bytes(section)?;
        for rela in relocations.iter().filter(|rela| rela.rtype() == R_ARM_V4BX) {
            let at = rela.r_offset as usize;
            if bytes.len() >= at + 4
                && bald_arm_a8::is_v4bx_site(bald_arm_a8::word(bytes, at, layout.big_endian))
            {
                sites.push(Site::of(PatchKind::V4bx, file, section, at));
            }
        }
    }
    Ok(sites)
}

/// Bytes per 32-bit ARM stub: room for the largest kind asked for.
fn arm_stub_size(errata: Errata) -> u64 {
    let mut size = 0;
    if errata.cortex_a8 || errata.v4bx_interworking {
        size = bald_arm_a8::STUB_SIZE;
    }
    if errata.vfp11 != Vfp11Fix::None {
        size = size.max(bald_arm_errata::vfp11::VENEER_SIZE);
    }
    if errata.stm32l4xx != Stm32l4xxFix::None {
        size = size.max(bald_arm_errata::stm32l4xx::VENEER_SIZE);
    }
    size
}

/// 32-bit ARM's mapping symbols for the VFP11 scan: `$a` opens ARM code,
/// `$t` and `$d` close it.
fn arm_mapping_symbol(name: &[u8]) -> Option<bool> {
    thumb_mapping_symbol(name).map(|thumb| !thumb && name[1] == b'a')
}

/// VFP11 sites in ARM code and STM32L4xx sites in Thumb code, which depend
/// on no address: GNU ld scans each object's code sections once.
fn scan_file_loads(
    file: usize,
    obj: FileRef,
    layout: ErrataLayout<'_, '_>,
    errata: Errata,
) -> Result<Vec<Site>> {
    let mut code = Vec::new();
    for (section, placement) in layout.placements[file].iter().enumerate() {
        let shdr = &obj.sections[section];
        if placement.out_sec.output_section().is_some()
            && shdr.sh_type == SHT_PROGBITS
            && shdr.sh_flags & SHF_EXECINSTR != 0
            && !layout.folded(file, section)
        {
            code.push(section);
        }
    }
    let mut sites = Vec::new();
    if code.is_empty() {
        return Ok(sites);
    }
    if errata.vfp11 != Vfp11Fix::None {
        let vector = errata.vfp11 == Vfp11Fix::Vector;
        for (section, start, end) in code_ranges_by(obj, &code, arm_mapping_symbol)? {
            let bytes = obj.section_bytes(section)?;
            let big = layout.big_endian;
            bald_arm_errata::vfp11::scan(bytes, (start, end), vector, big, |offset| {
                sites.push(Site::of(PatchKind::Vfp11, file, section, offset));
            });
        }
    }
    if errata.stm32l4xx != Stm32l4xxFix::None {
        let all = errata.stm32l4xx == Stm32l4xxFix::All;
        for (section, start, end) in code_ranges_by(obj, &code, thumb_mapping_symbol)? {
            let bytes = obj.section_bytes(section)?;
            let big = layout.big_endian;
            bald_arm_errata::stm32l4xx::scan(bytes, (start, end), all, big, |offset| {
                sites.push(Site::of(PatchKind::Stm32l4xx, file, section, offset));
            })
            .map_err(|offset| {
                anyhow::anyhow!(
                    "{}({}+{offset:#x}): multiple load detected in non-last IT block \
                     instruction: STM32L4XX veneer cannot be generated; use gcc option \
                     -mrestrict-it to generate only one instruction per IT block",
                    obj.name,
                    String::from_utf8_lossy(obj.section_name(&obj.sections[section])),
                )
            })?;
        }
    }
    Ok(sites)
}

fn pool_capacity(
    files: &[FileRef],
    layout: ErrataLayout<'_, '_>,
    file: usize,
    section: usize,
) -> Option<u64> {
    if !layout.incremental {
        return None;
    }
    let object = files[file];
    let header = &object.sections[section];
    let output = layout.placements[file][section].out_sec.output_section()?;
    (object.section_name(header).starts_with(b".text")
        && bald_layout_bin_names::incremental_pad_eligible(
            header.sh_type,
            header.sh_flags,
            &layout.outsecs[output].name,
        ))
    .then(|| bald_input_types::incremental_slot_of(object.section_geometry(section).0))
}
