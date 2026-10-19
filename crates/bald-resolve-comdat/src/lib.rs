//! COMDAT and legacy linkonce deduplication.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::FxHashSet;

use bald_input_storage::{ArenaAlloc, LinkStorage, par_collect_ok};
use bald_input_types::{ComdatGroupId, FileId, FileRef, SectionId};
use bald_parallel_write::{prefetch_ahead, prefetch_read};
use bald_resolve_types::{NSHARDS, same_name};

/// COMDAT group deduplication: for each GRP_COMDAT signature, the first file
/// (in link order) owns the group; every other file's group members are
/// discarded before layout. Runs after archive extraction (only live files
/// can own a group — mold's ordering lesson) and before layout.
///
/// Returns, for each file, an optional per-section discard mask.
pub fn dedup_comdats<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
) -> Result<Vec<Option<Vec<bool>>>> {
    // Plain-C links have no COMDAT groups; skip all three passes.
    if files.iter().all(|o| o.comdat_groups.is_empty()) {
        return Ok(dedup_linkonce(
            files,
            (0..files.len()).map(|_| None).collect(),
        ));
    }

    // A C++ link carries tens of thousands of COMDAT groups (66k on a mold
    // self-link, ~10 ms serial), and the per-group work — decoding + hashing
    // a long mangled signature, a scattered read of the group content — is
    // exactly the shape everything else here shards by name route. Ownership
    // is "first file in command-line order defining the signature"; a
    // signature's occurrences all land in one shard, and each shard walks
    // files in order, so the winner per signature is identical to the
    // serial scan's.

    // Phase A (parallel per shard): first occurrence wins, later ones lose.
    // Parse already built each file's stable shard partition while its group
    // descriptors were hot; this phase only streams the selected ranges.
    // losers keep their content slice for the mask fill.
    let losers: Vec<Vec<LostGroup<'link>>> = (0..NSHARDS)
        .into_par_iter()
        .map(|sh| {
            // The occurrences routed to this shard bound the distinct
            // signatures it can hold, and parse already recorded each file's
            // per-shard range. Sizing once avoids rehashing while the table
            // grows, otherwise the dominant cost here on a C++ link.
            let cap: usize = files
                .iter()
                .map(|o| (o.comdat_offsets[sh + 1] - o.comdat_offsets[sh]) as usize)
                .sum();
            let mut table: hashbrown::HashTable<(u64, u32), ArenaAlloc> =
                hashbrown::HashTable::with_capacity_in(cap, ArenaAlloc::new(storage));
            let mut lost = Vec::new();
            let mut ahead = prefetch_ahead().then(|| Lookahead::new(files, sh));
            for (fi, obj) in files.iter().enumerate() {
                let file = FileId::from_usize_unchecked(fi);
                let (order, offsets) = (obj.comdat_order, obj.comdat_offsets);
                for &gi in &order[offsets[sh] as usize..offsets[sh + 1] as usize] {
                    if let Some(ahead) = &mut ahead {
                        ahead.step();
                    }
                    let g = &obj.comdat_groups[gi.index()];
                    if !g.comdat {
                        continue;
                    }
                    match table.entry(
                        g.confirm,
                        |e| same_name(e.0, e.1 as usize, g.confirm, g.sig_len as usize),
                        |e| e.0,
                    ) {
                        hashbrown::hash_table::Entry::Occupied(_) => {
                            lost.push(LostGroup {
                                file,
                                members: g.members,
                            });
                        }
                        hashbrown::hash_table::Entry::Vacant(v) => {
                            v.insert((g.confirm, g.sig_len));
                        }
                    }
                }
            }
            lost
        })
        .collect();

    // Phase B: fill each file's discard mask in parallel. Every shard's
    // losers are already in file order, so a file finds its own by binary
    // search instead of a serial regrouping pass. Member indices are
    // validated for losing groups only.
    par_collect_ok(
        files
            .par_iter()
            .enumerate()
            .map(|(fi, obj)| -> Result<Option<Vec<bool>>> {
                let file = FileId::from_usize_unchecked(fi);
                let mut mask: Option<Vec<bool>> = None;
                for shard in &losers {
                    let start = shard.partition_point(|lost| lost.file < file);
                    for lost in shard[start..].iter().take_while(|lost| lost.file == file) {
                        let mask = mask.get_or_insert_with(|| vec![false; obj.sections.len()]);
                        for &member in lost.members {
                            let m = member.index();
                            if m >= obj.sections.len() {
                                bail!("{}: group member section index out of range", obj.name);
                            }
                            mask[m] = true;
                        }
                    }
                }
                Ok(mask)
            }),
    )
    .map(|masks| dedup_linkonce(files, masks))
}

/// Groups ahead of the shard walk whose descriptors are fetched.
const GROUP_AHEAD: usize = 12;
/// Files ahead whose headers are fetched; their shard rows and first order
/// entries follow at half and a quarter of the distance.
const FILE_AHEAD: usize = 8;

/// A cursor over one shard's group occurrences, kept a fixed distance ahead
/// of the deduplicating walk, whose scattered descriptor and per-file header
/// reads are memory-latency bound. Only large links run it
/// (`prefetch_ahead`).
struct Lookahead<'a, 'link> {
    files: &'a [FileRef<'link>],
    shard: usize,
    /// The file `rest` belongs to (`usize::MAX` before the first).
    file: usize,
    rest: &'link [ComdatGroupId],
}

impl<'a, 'link> Lookahead<'a, 'link> {
    fn new(files: &'a [FileRef<'link>], shard: usize) -> Self {
        let mut ahead = Self {
            files,
            shard,
            file: usize::MAX,
            rest: &[],
        };
        for _ in 0..GROUP_AHEAD {
            ahead.step();
        }
        ahead
    }

    #[inline(always)]
    fn step(&mut self) {
        loop {
            if let Some((gi, rest)) = self.rest.split_first() {
                self.rest = rest;
                if let Some(group) = self.files[self.file].comdat_groups.get(gi.index()) {
                    prefetch_read(group);
                }
                return;
            }
            if !self.next_file() {
                return;
            }
        }
    }

    #[inline(never)]
    fn next_file(&mut self) -> bool {
        let file = self.file.wrapping_add(1);
        let Some(obj) = self.files.get(file) else {
            self.file = self.files.len();
            return false;
        };
        let sh = self.shard;
        if let Some(far) = self.files.get(file + FILE_AHEAD) {
            prefetch_read(&far.comdat_order);
            prefetch_read(&far.comdat_offsets);
            prefetch_read(&far.comdat_groups);
        }
        if let Some(mid) = self.files.get(file + FILE_AHEAD / 2) {
            prefetch_read(&mid.comdat_offsets[sh]);
        }
        if let Some(near) = self.files.get(file + FILE_AHEAD / 4)
            && let Some(first) = near.comdat_order.get(near.comdat_offsets[sh] as usize)
        {
            prefetch_read(first);
        }
        let offsets = obj.comdat_offsets;
        self.file = file;
        self.rest = obj
            .comdat_order
            .get(offsets[sh] as usize..offsets[sh + 1] as usize)
            .unwrap_or(&[]);
        true
    }
}

#[derive(Clone, Copy)]
struct LostGroup<'link> {
    file: FileId,
    members: &'link [SectionId],
}

#[derive(Clone, Copy)]
struct LinkonceSection<'link> {
    section: SectionId,
    name: &'link [u8],
}

struct FileLinkonceSections<'link> {
    file: FileId,
    sections: Vec<LinkonceSection<'link>>,
}

/// `.gnu.linkonce.*`: COMDAT before there were section groups.
///
/// One section per vague-linkage definition, named after it, and the rule is
/// the same as a group's: the first one wins and every later section of that
/// name is discarded, symbols and all. Without this a second copy is a
/// duplicate-symbol error.
fn dedup_linkonce<'link>(
    files: &[FileRef<'link>],
    mut masks: Vec<Option<Vec<bool>>>,
) -> Vec<Option<Vec<bool>>> {
    const PREFIX: &[u8] = b".gnu.linkonce.";
    // Parse already looked at every section's name (it has to, for
    // `.gnu.lto_`) and recorded the answer; rescanning here is measurable on
    // large links for a construction no current compiler emits.
    if files.iter().all(|obj| !obj.has_linkonce) {
        return masks;
    }
    let found: Vec<FileLinkonceSections<'link>> = files
        .par_iter()
        .enumerate()
        .filter(|(_, obj)| obj.has_linkonce)
        .map(|(fi, obj)| {
            let hits: Vec<LinkonceSection<'link>> = obj
                .sections
                .iter()
                .enumerate()
                .filter_map(|(shndx, shdr)| {
                    let name = obj.section_name(shdr);
                    name.starts_with(PREFIX).then_some(LinkonceSection {
                        section: SectionId::from_usize_unchecked(shndx),
                        name,
                    })
                })
                .collect();
            FileLinkonceSections {
                file: FileId::from_usize_unchecked(fi),
                sections: hits,
            }
        })
        .collect();
    // Few objects, few sections each: the first occurrence in command-line
    // order owns the name, exactly as with a group signature.
    let mut seen: FxHashSet<&'link [u8]> = FxHashSet::default();
    for found in found {
        let fi = found.file.index();
        for hit in found.sections {
            let shndx = hit.section.index();
            if masks[fi].as_ref().is_some_and(|m| m[shndx]) {
                continue;
            }
            if !seen.insert(hit.name) {
                masks[fi].get_or_insert_with(|| vec![false; files[fi].sections.len()])[shndx] =
                    true;
            }
        }
    }
    masks
}
