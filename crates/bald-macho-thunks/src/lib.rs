//! ARM64 branch-range thunks for Mach-O images. A `bl` or `b` reaches
//! +-128 MiB; when the image may be larger, each code atom whose branches
//! may fall short gets an island of thunks right after it, as lld-link and
//! ld64 place theirs, and a later branch to the same target reuses an
//! earlier island's thunk while that one is still in its reach. A branch
//! that reaches its target goes there directly; only the others take the
//! thunk, which reaches anywhere within +-4 GiB through x16.

use anyhow::{Context, Result, bail};
use rustc_hash::FxHashMap;

use bald_macho_core::{MachoPlacements, OutSec};
use bald_macho_ids::{AtomId, InputSymbolId, ObjectId, OutputSectionId, SymbolId};
use bald_macho_input::MachoObject;
use bald_macho_names::{NameId, ObjectNames};
use bald_macho_types::ARM64_RELOC_BRANCH26;
use bald_macho_types::pairs::paired_relocations;

pub const THUNK_SIZE: u64 = 12;

/// How far a branch reaches either way.
const REACH: u64 = 1 << 27;

/// The code of a thunk at `at` to `target`: `b` when it reaches, else
/// `adrp`, `add` and `br` through x16, which a call may clobber.
/// Reject unaligned addresses and targets outside ADRP's signed page reach.
pub fn code(at: u64, target: u64) -> Result<[u8; THUNK_SIZE as usize]> {
    if (at | target) & 3 != 0 {
        bail!("ARM64 branch thunk at {at:#x} has an unaligned target {target:#x}");
    }
    let distance = i128::from(target) - i128::from(at);
    let words: [u32; 3] = if (-i128::from(REACH)..i128::from(REACH)).contains(&distance) {
        let imm26 = ((distance >> 2) as u32) & 0x03ff_ffff;
        [0x1400_0000 | imm26, 0xd420_0000, 0xd420_0000]
    } else {
        // ADRP counts pages: a byte-distance check loses the edge pages.
        let pages = (i128::from(target & !0xfff) - i128::from(at & !0xfff)) >> 12;
        if !(-(1 << 20)..(1 << 20)).contains(&pages) {
            bail!("ARM64 branch thunk at {at:#x} cannot reach {target:#x}");
        }
        [
            bald_aarch64_encoding::patch_adr(0x9000_0010, pages as i64),
            0x9100_0210 | (((target & 0xfff) as u32) << 10),
            0xd61f_0200,
        ]
    };
    let mut bytes = [0; THUNK_SIZE as usize];
    for (index, word) in words.into_iter().enumerate() {
        bytes[index * 4..][..4].copy_from_slice(&word.to_le_bytes());
    }
    Ok(bytes)
}

/// A branch's thunk: its offset in its output section, and whether this
/// branch writes it (each thunk has one writer).
#[derive(Clone, Copy)]
struct Slot {
    out_sec: OutputSectionId,
    offset: u64,
    writes: bool,
}

/// Each branch relocation that may need a thunk, by atom and relocation
/// index. Empty when every branch reaches.
#[derive(Default)]
pub struct BranchThunks {
    sites: FxHashMap<(AtomId, u32), Slot>,
}

impl BranchThunks {
    #[cfg(test)]
    /// Routing dependencies in relocation order, including shared slots.
    fn dependencies(&self, atom: AtomId, relocations: usize) -> Vec<(u32, OutputSectionId, u64, bool)> {
        (0..relocations)
            .filter_map(|r| {
                let s = self.sites.get(&(atom, r as u32))?;
                Some((r as u32, s.out_sec, s.offset, s.writes))
            })
            .collect()
    }

    #[cfg(test)]
    /// Disjoint thunk ranges owned by this atom, in relocation order.
    fn output_ranges(&self, atom: AtomId, relocations: usize, sections: &[OutSec]) -> Vec<std::ops::Range<usize>> {
        self.dependencies(atom, relocations)
            .into_iter()
            .filter(|(_, _, _, writes)| *writes)
            .map(|(_, section, offset, _)| {
                let start = (u64::from(sections[section.index()].offset) + offset) as usize;
                start..start + THUNK_SIZE as usize
            })
            .collect()
    }

    pub fn is_empty(&self) -> bool {
        self.sites.is_empty()
    }
}

/// What a thunk jumps to. Branches to the same name resolve alike, so any
/// object's may share one; with an addend, only one object's branches to
/// the same symbol do. A section-relative branch has its own.
#[derive(Clone, Copy, PartialEq, Eq, Hash)]
enum Target {
    Name(NameId),
    Local(ObjectId, SymbolId, i64),
    Unique(AtomId, u32),
}

struct Site {
    relocation: u32,
    offset: u64,
    target: Target,
}

fn sites(object: &MachoObject, object_names: &ObjectNames, atom: AtomId) -> Vec<Site> {
    let mut sites = Vec::new();
    let section = &object.sections[atom.section().index()];
    for paired in paired_relocations(&section.relocs, object.cputype) {
        let (index, relocation, addend) = (paired.index, paired.reloc, paired.addend());
        if relocation.r_type() != ARM64_RELOC_BRANCH26 {
            continue;
        }
        let index = index as u32;
        let symbol = SymbolId::from_raw(relocation.symbolnum());
        let target = match object.symbols.get(symbol.index()) {
            Some(nlist) if relocation.is_extern() && nlist.is_ext() && addend == 0 => {
                Target::Name(object_names.get(InputSymbolId::new(atom.object(), symbol)))
            }
            Some(_) if relocation.is_extern() => Target::Local(atom.object(), symbol, addend),
            _ => Target::Unique(atom, index),
        };
        sites.push(Site { relocation: index, offset: relocation.r_address as u64, target });
    }
    sites
}

fn align_up(value: u64, alignment: u64) -> Result<u64> {
    value.checked_next_multiple_of(alignment).context("ARM64 branch thunks overflow their section")
}

fn island_shift(islands: &[(u64, u64)], offset: u64) -> u64 {
    let before = islands.partition_point(|&(end, _)| end <= offset);
    before.checked_sub(1).map_or(0, |index| islands[index].1)
}

/// Plan the thunks of an arm64 image whose sections are sized but not yet
/// placed, inserting each island into its output section and moving the
/// atoms after it. An image too small for any branch to fall short gets
/// none.
pub fn plan(
    objects: &[MachoObject],
    object_names: &ObjectNames,
    out_secs: &mut [OutSec],
    placements: &mut MachoPlacements,
) -> Result<BranchThunks> {
    // Bound the space needed before collecting sites. Each relocation can
    // create at most one thunk in the exact span check below.
    let span = out_secs.iter().fold(0u64, |span, section| {
        let alignment = 1u64.checked_shl(section.align_pow2).unwrap_or(u64::MAX);
        span.saturating_add(section.size).saturating_add(alignment.max(1 << 14))
    });
    if span < REACH {
        let mut remaining = (REACH - 1 - span) / (THUNK_SIZE * 2);
        // Only branch sites take thunks, and every input's branches bound
        // the placed atoms'. Counting them object by object, in parallel,
        // avoids visiting every placed atom serially.
        let branches: usize = {
            use rayon::prelude::*;
            (objects.par_iter())
                .map(|object| {
                    (object.sections.iter().flat_map(|section| &section.relocs))
                        .filter(|relocation| relocation.r_type() == ARM64_RELOC_BRANCH26)
                        .count()
                })
                .sum()
        };
        if branches as u64 <= remaining {
            return Ok(BranchThunks::default());
        }
        let fits = out_secs.iter().filter(|section| !section.zerofill).all(|section| {
            section.parts.iter().all(|&(atom, _)| {
                let input = &objects[atom.object().index()].sections[atom.section().index()];
                let count = input.relocs.len() as u64;
                if count > remaining {
                    return false;
                }
                remaining -= count;
                true
            })
        });
        if fits {
            return Ok(BranchThunks::default());
        }
    }
    let mut by_section: Vec<Vec<(u64, AtomId, Vec<Site>)>> = Vec::new();
    let mut site_count = 0u64;
    for section in out_secs.iter() {
        let mut parts = Vec::new();
        if !section.zerofill {
            for &(atom, offset) in &section.parts {
                let sites = sites(&objects[atom.object().index()], object_names, atom);
                site_count += sites.len() as u64;
                if !sites.is_empty() {
                    parts.push((offset, atom, sites));
                }
            }
        }
        parts.sort_unstable_by_key(|&(offset, ..)| offset);
        by_section.push(parts);
    }
    // Every two addresses a branch joins lie within this span, segment
    // padding and the thunks themselves included.
    let span = span.saturating_add(site_count.saturating_mul(THUNK_SIZE * 2));
    let mut thunks = BranchThunks::default();
    if span < REACH {
        return Ok(thunks);
    }
    for (index, parts) in by_section.into_iter().enumerate() {
        if parts.is_empty() {
            continue;
        }
        let out_sec = OutputSectionId::from_usize_unchecked(index);
        let alignment = 1u64
            .checked_shl(out_secs[index].align_pow2)
            .context("Mach-O section alignment exponent is too large")?
            .max(4);
        // The latest thunk for each target, by final offset.
        let mut latest: FxHashMap<Target, u64> = FxHashMap::default();
        // (original end of a code atom, cumulative bytes inserted there and before it).
        // The code atoms are disjoint and visited in offset order, so their ends are sorted.
        let mut islands: Vec<(u64, u64)> = Vec::new();
        let mut shift = 0u64;
        for (offset, atom, sites) in parts {
            let size = objects[atom.object().index()].sections[atom.section().index()].size;
            let end = offset + size;
            let island = align_up(end + shift, 4)?;
            let mut slots: FxHashMap<Target, u64> = FxHashMap::default();
            for site in sites {
                let at = offset + shift + site.offset;
                // Keep a margin for the islands this one's reuse cannot see.
                let reach = REACH - (REACH >> 3);
                let key = (atom, site.relocation);
                if let Some(&slot) = latest.get(&site.target)
                    && at - slot < reach
                    && !slots.contains_key(&site.target)
                {
                    let writes = false;
                    let offset = slot;
                    thunks.sites.insert(key, Slot { out_sec, offset, writes });
                    continue;
                }
                let next = island + slots.len() as u64 * THUNK_SIZE;
                let offset = *slots.entry(site.target).or_insert(next);
                let writes = offset == next;
                thunks.sites.insert(key, Slot { out_sec, offset, writes });
            }
            if slots.is_empty() {
                continue;
            }
            let used = island - (end + shift) + slots.len() as u64 * THUNK_SIZE;
            let inserted = align_up(used, alignment)?;
            latest.extend(slots);
            shift = (shift.checked_add(inserted)).context("ARM64 branch thunks overflow")?;
            islands.push((end, shift));
        }
        let moved = |offset| island_shift(&islands, offset);
        // Folded atoms share their representative's placement, so every
        // placement in the section moves, not just its parts.
        for (object_index, object) in objects.iter().enumerate() {
            for section in 0..object.sections.len() {
                let atom = AtomId::from_indices_unchecked(object_index, section);
                if let Some(mut placement) = placements.get(atom)
                    && placement.out_sec == out_sec
                {
                    placement.offset += moved(placement.offset);
                    placements.set(atom, Some(placement));
                }
            }
        }
        let section = &mut out_secs[index];
        for (_, offset) in &mut section.parts {
            *offset += moved(*offset);
        }
        section.size = (section.size.checked_add(shift)).context("ARM64 branch thunks overflow")?;
    }
    Ok(thunks)
}

/// The address the branch at `place` in `atom` (relocation `relocation`)
/// to `target` goes to: the target when in reach, else its thunk. The
/// branch that writes a thunk writes it even when it reaches the target.
pub fn route(
    out: &mut [u8],
    out_secs: &[OutSec],
    thunks: &BranchThunks,
    (atom, relocation): (AtomId, usize),
    place: u64,
    target: u64,
) -> Result<u64> {
    let Some(slot) = thunks.sites.get(&(atom, relocation as u32)) else {
        return Ok(target);
    };
    let section = &out_secs[slot.out_sec.index()];
    let thunk = section.addr + slot.offset;
    if slot.writes {
        let field = usize::try_from(u64::from(section.offset) + slot.offset)?;
        let bytes = (out.get_mut(field..field + THUNK_SIZE as usize))
            .context("an ARM64 branch thunk lies outside the image")?;
        bytes.copy_from_slice(&code(thunk, target)?);
    }
    let distance = i128::from(target) - i128::from(place);
    if distance & 3 == 0 && (-i128::from(REACH)..i128::from(REACH)).contains(&distance) {
        return Ok(target);
    }
    Ok(thunk)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bald_binary_read::endian::{ByteOrder, Le};

    #[test]
    fn island_shifts_include_islands_at_the_placement_boundary() {
        let islands = [(16, 12), (40, 24), (72, 48)];
        assert_eq!(island_shift(&[], 100), 0);
        for (offset, shift) in [(0, 0), (15, 0), (16, 12), (39, 12), (40, 24), (71, 24), (72, 48), (100, 48)] {
            assert_eq!(island_shift(&islands, offset), shift, "offset {offset}");
        }
    }

    #[test]
    fn owned_thunks_and_shared_routes_have_distinct_replay_dependencies() {
        let atom = AtomId::from_indices_unchecked(0, 0);
        let mut thunks = BranchThunks::default();
        let section = OutputSectionId::from_usize_unchecked(0);
        thunks.sites.insert((atom, 0), Slot { out_sec: section, offset: 8, writes: true });
        thunks.sites.insert((atom, 2), Slot { out_sec: section, offset: 8, writes: false });
        let sections = vec![OutSec {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            flags: 0,
            align_pow2: 2,
            size: 20,
            addr: 0x1000,
            offset: 32,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: vec![],
        }];
        assert_eq!(thunks.output_ranges(atom, 3, &sections), vec![40..52]);
        let dependencies = thunks.dependencies(atom, 3);
        assert_eq!(dependencies.len(), 2);
        assert_eq!(dependencies[0], (0, section, 8, true));
        assert_eq!(dependencies[1], (2, section, 8, false));
        let mut output = [0u8; 52];
        route(&mut output, &sections, &thunks, (atom, 0), 0x1000, 0x2000).unwrap();
        assert_eq!(&output[40..52], &code(0x1008, 0x2000).unwrap());
        assert_eq!(route(&mut output, &sections, &thunks, (atom, 2), 0x1000, 0x2000_0000).unwrap(), 0x1008);
        assert_eq!(&output[40..52], &code(0x1008, 0x2000).unwrap());
    }

    #[test]
    fn thunks_branch_directly_or_through_x16() {
        let near = code(0x1000, 0x2000).unwrap();
        assert_eq!(Le::get_at::<u32>(&near, 0), 0x1400_0400);
        let far = code(0x1_0000_1000, 0x1_2000_2abc).unwrap();
        let word = |index: usize| u32::from_le_bytes(far[index * 4..][..4].try_into().unwrap());
        assert_eq!(word(0) & 0x9f00_001f, 0x9000_0010);
        assert_eq!(bald_aarch64_encoding::adr_immediate(word(0)), 0x2_0001);
        assert_eq!(word(1), 0x9100_0210 | (0xabc << 10));
        assert_eq!(word(2), 0xd61f_0200);
    }

    fn routed_thunk(at: u64, target: u64) -> Result<[u8; 12]> {
        let atom = AtomId::from_indices_unchecked(0, 0);
        let section = OutSec {
            segname: "__TEXT".into(),
            sectname: "__text".into(),
            flags: 0,
            align_pow2: 2,
            size: 12,
            addr: at,
            offset: 0,
            zerofill: false,
            reserved1: 0,
            reserved2: 0,
            parts: Vec::new(),
        };
        let thunks = BranchThunks {
            sites: [((atom, 0), Slot { out_sec: OutputSectionId::from_usize_unchecked(0), offset: 0, writes: true })]
                .into_iter()
                .collect(),
        };
        let mut output = [0; 12];
        route(&mut output, &[section], &thunks, (atom, 0), at - 4, target)?;
        Ok(output)
    }

    #[test]
    fn forward_thunk_range_is_measured_in_pages() {
        // Fewer than 4 GiB of bytes, but 2^20 pages: ADRP cannot encode it.
        let at = 0x1_0000_1ffc;
        let target = 0x2_0000_1ff8;
        assert!(target - at < 1 << 32);
        assert!(routed_thunk(at, target).is_err());
    }

    #[test]
    fn backward_thunk_range_includes_the_whole_last_page() {
        let at = 0x2_0000_1ffc;
        let target = 0x1_0000_1000;
        assert!(at - target > 1 << 32);
        let bytes = routed_thunk(at, target).unwrap();
        let adrp = Le::get_at::<u32>(&bytes, 0);
        assert_eq!(bald_aarch64_encoding::adr_immediate(adrp), -(1 << 20));
    }
}
