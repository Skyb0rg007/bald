//! COMDAT and legacy linkonce deduplication.

use anyhow::{Result, bail};
use rayon::prelude::*;
use rustc_hash::{FxHashMap, FxHashSet};

use bald_input_storage::{ArenaAlloc, LinkStorage, par_collect_ok};
use bald_input_types::{COMDAT_BYTES_UNKNOWN, ComdatGroupId, FileId, FileRef, SectionId};
use bald_parallel_write::{prefetch_ahead, prefetch_read};
use bald_resolve_types::{NSHARDS, same_name};

/// COMDAT group deduplication: for each GRP_COMDAT signature, the first file
/// (in link order) owns the group; every other file's group members are
/// discarded before layout. Runs after archive extraction (only live files
/// can own a group — mold's ordering lesson) and before layout.
///
/// Returns, for each file, an optional per-section discard mask.
pub fn dedup_comdats<'link>(storage: &'link LinkStorage, files: &[FileRef<'link>], lld: bool) -> Result<Discards> {
    // Plain-C links have no COMDAT groups; skip all three passes.
    if files.iter().all(|o| o.comdat_groups.is_empty()) {
        let masks = dedup_linkonce(storage, files, (0..files.len()).map(|_| None).collect(), lld);
        let mut dropped = vec![None; files.len()];
        let masks = drop_link_order_dependents(files, masks, &mut dropped);
        return Ok(Discards { masks, dropped_bytes: dropped });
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
    let read_order = bald_resolve_load_order::group_files(files);
    let prefetch = prefetch_ahead();
    let reordered_prefetch: Option<Vec<FileRef<'link>>> =
        read_order.as_ref().filter(|_| prefetch).map(|order| order.iter().map(|&file| files[file]).collect());
    let prefetch_files = reordered_prefetch.as_deref().unwrap_or(files);
    let losers: Vec<Vec<LostGroup<'link>>> = (0..NSHARDS)
        .into_par_iter()
        .map(|sh| {
            // The occurrences routed to this shard bound the distinct
            // signatures it can hold, and parse already recorded each file's
            // per-shard range. Sizing once avoids rehashing while the table
            // grows, otherwise the dominant cost here on a C++ link. C++
            // links repeat each signature about three times (Chrome debug:
            // 14.8M occurrences, 4.9M distinct), so half the bound still
            // avoids rehashing while faulting in half the pages. The loser
            // list reserves the full bound: untouched capacity costs no
            // faults, and it never reallocates.
            let cap: usize = files.iter().map(|o| (o.comdat_offsets[sh + 1] - o.comdat_offsets[sh]) as usize).sum();
            let mut table: hashbrown::HashTable<(u64, u32), ArenaAlloc> =
                hashbrown::HashTable::with_capacity_in(cap / 2, ArenaAlloc::new(storage));
            let mut lost = Vec::with_capacity(cap);
            let mut ahead = prefetch.then(|| Lookahead::new(prefetch_files, sh));
            for ordinal in 0..files.len() {
                let fi = read_order.as_ref().map_or(ordinal, |order| order[ordinal]);
                let obj = files[fi];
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
                            let bytes = obj.comdat_bytes.get(gi.index()).copied().unwrap_or(COMDAT_BYTES_UNKNOWN);
                            lost.push(LostGroup { file, bytes, members: g.members });
                        }
                        hashbrown::hash_table::Entry::Vacant(v) => {
                            v.insert((g.confirm, g.sig_len));
                        }
                    }
                }
            }
            if read_order.is_some() {
                lost.sort_unstable_by_key(|group| group.file);
            }
            lost
        })
        .collect();

    // Phase B: fill each file's discard mask in parallel. Every shard's
    // losers are already in file order, so a file finds its own by binary
    // search instead of a serial regrouping pass. Member indices are
    // validated for losing groups only.
    // Each file's dropped copied bytes come from the losing groups' parse-time
    // sums, so the live-size estimate need not read every losing header.
    let filled = par_collect_ok(files.par_iter().enumerate().map(|(fi, obj)| -> Result<_> {
        let file = FileId::from_usize_unchecked(fi);
        let mut mask: Option<Vec<bool>> = None;
        let mut dropped = Some(0u64);
        for shard in &losers {
            let start = shard.partition_point(|lost| lost.file < file);
            for lost in shard[start..].iter().take_while(|lost| lost.file == file) {
                dropped = dropped.filter(|_| lost.bytes != COMDAT_BYTES_UNKNOWN).map(|d| d + u64::from(lost.bytes));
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
        Ok((mask, dropped))
    }))?;
    let (masks, mut dropped): (Vec<_>, Vec<_>) = filled.into_iter().unzip();
    // Legacy linkonce discards are rare; their files' bytes are recomputed.
    for (dropped, obj) in dropped.iter_mut().zip(files) {
        if obj.section_features.has_linkonce() {
            *dropped = None;
        }
    }
    let masks = drop_link_order_dependents(files, dedup_linkonce(storage, files, masks, lld), &mut dropped);
    Ok(Discards { masks, dropped_bytes: dropped })
}

/// Discard masks, and per file the copied bytes they drop when known
/// without re-reading headers (`None`: sum the masked headers instead).
pub struct Discards {
    pub masks: Vec<Option<Vec<bool>>>,
    pub dropped_bytes: Vec<Option<u64>>,
}

/// A link-order section outside the group it describes (GCC <= 10's
/// `__patchable_function_entries`) goes with the losing copy, as in ld.
/// Only files that lost a section pay for the header walk.
/// Sections it newly drops add their copied bytes to `dropped`.
fn drop_link_order_dependents(
    files: &[FileRef<'_>],
    mut masks: Vec<Option<Vec<bool>>>,
    dropped: &mut [Option<u64>],
) -> Vec<Option<Vec<bool>>> {
    (masks.par_iter_mut().zip(dropped.par_iter_mut()).zip(files.par_iter())).for_each(|((mask, dropped), obj)| {
        let Some(mask) = mask.as_mut().filter(|_| obj.may_have_link_order) else {
            return;
        };
        // Parse listed the link-order sections; synthetic objects list none.
        let listed = obj.link_order_sections.iter().map(|&si| si as usize);
        let all = obj.link_order_sections.is_empty().then_some(0..obj.sections.len()).into_iter().flatten();
        for si in listed.chain(all) {
            let shdr = &obj.sections[si];
            if shdr.sh_flags & bald_elf_types::SHF_LINK_ORDER != 0
                && mask.get(shdr.sh_link as usize).is_some_and(|&lost| lost)
            {
                if !mask[si] && obj.sec_class.get(si).is_some_and(|class| class.copied()) {
                    *dropped = dropped.map(|d| d + shdr.sh_size);
                }
                mask[si] = true;
            }
        }
    });
    masks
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
        let mut ahead = Self { files, shard, file: usize::MAX, rest: &[] };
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
        self.rest = obj.comdat_order.get(offsets[sh] as usize..offsets[sh + 1] as usize).unwrap_or(&[]);
        true
    }
}

#[derive(Clone, Copy)]
struct LostGroup<'link> {
    file: FileId,
    /// The group's parse-time copied bytes (fits beside `file`).
    bytes: u32,
    members: &'link [SectionId],
}

#[derive(Clone, Copy)]
struct LinkonceSection<'link> {
    section: SectionId,
    name: &'link [u8],
    /// The (confirm, length) name key of the symbol this section defines
    /// under its own key (`.gnu.linkonce.t.thunk` → `thunk`), which a
    /// single-member COMDAT group of that signature stands for.
    key: Option<(u64, u32)>,
}

struct FileLinkonceSections<'link> {
    file: FileId,
    sections: Vec<LinkonceSection<'link>>,
}

const LINKONCE: &[u8] = b".gnu.linkonce.";

/// GNU looks up both constructions by the suffix, then compares their symbols.
fn key_linkonce(storage: &LinkStorage, hits: &mut [LinkonceSection<'_>]) {
    for hit in hits {
        let rest = &hit.name[LINKONCE.len()..];
        if let Some(dot) = rest.iter().position(|&b| b == b'.') {
            let name = &rest[dot + 1..];
            hit.key = Some((bald_resolve_types::name_confirm(storage.name_hash().keys(), name), name.len() as u32));
        }
    }
}

/// `.gnu.linkonce.*`: COMDAT before there were section groups.
///
/// One section per vague-linkage definition, named after it, and the rule is
/// the same as a group's: the first one wins and every later section of that
/// name is discarded, symbols and all. Without this a second copy is a
/// duplicate-symbol error. As in ld, a single-member COMDAT group signed
/// with a section's key is a copy too, whichever comes first.
fn dedup_linkonce<'link>(
    storage: &LinkStorage,
    files: &[FileRef<'link>],
    mut masks: Vec<Option<Vec<bool>>>,
    lld: bool,
) -> Vec<Option<Vec<bool>>> {
    // Parse already looked at every section's name (it has to, for
    // `.gnu.lto_`) and recorded the answer; rescanning here is measurable on
    // large links for a construction no current compiler emits.
    if files.iter().all(|obj| !obj.section_features.has_linkonce()) {
        return masks;
    }
    let mut found: Vec<FileLinkonceSections<'link>> = files
        .par_iter()
        .enumerate()
        .filter(|(_, obj)| obj.section_features.has_linkonce())
        .map(|(fi, obj)| {
            let mut hits: Vec<LinkonceSection<'link>> = obj
                .sections
                .iter()
                .enumerate()
                .filter_map(|(shndx, shdr)| {
                    let name = obj.section_name(shdr);
                    (name.starts_with(LINKONCE)
                        && (!lld
                            || matches!(
                                name,
                                b".gnu.linkonce.t.__x86.get_pc_thunk.bx" | b".gnu.linkonce.t.__i686.get_pc_thunk.bx"
                            )))
                    .then_some(LinkonceSection {
                        section: SectionId::from_usize_unchecked(shndx),
                        name,
                        key: None,
                    })
                })
                .collect();
            if !lld {
                key_linkonce(storage, &mut hits);
            }
            FileLinkonceSections { file: FileId::from_usize_unchecked(fi), sections: hits }
        })
        .collect();
    let keys: FxHashSet<(u64, u32)> =
        (found.iter()).flat_map(|f| f.sections.iter().filter_map(|hit| hit.key)).collect();
    // Few objects, few sections each: the first occurrence in command-line
    // order owns the name, exactly as with a group signature. A key's owner
    // is a linkonce section (true) or a group (false).
    let mut seen: FxHashSet<&'link [u8]> =
        FxHashSet::with_capacity_and_hasher(found.iter().map(|f| f.sections.len()).sum(), Default::default());
    let mut owners: FxHashMap<(u64, u32), Owners> = FxHashMap::with_capacity_and_hasher(keys.len(), Default::default());
    let mut symbol_sets = SymbolSets((0..files.len()).map(|_| None).collect());
    let read_order = bald_resolve_load_order::group_files(files);
    if let Some(order) = &read_order {
        let mut ranks = vec![0; files.len()];
        for (rank, &file) in order.iter().enumerate() {
            ranks[file] = rank;
        }
        found.sort_unstable_by_key(|found| ranks[found.file.index()]);
    }
    let mut found = found.into_iter().peekable();
    for ordinal in 0..files.len() {
        let fi = read_order.as_ref().map_or(ordinal, |order| order[ordinal]);
        let obj = files[fi];
        let lose = |masks: &mut [Option<Vec<bool>>], shndx: usize| {
            masks[fi].get_or_insert_with(|| vec![false; obj.sections.len()])[shndx] = true;
        };
        // Only a link with a keyed section looks at the groups at all.
        for g in obj.comdat_groups.iter().filter(|_| !keys.is_empty()) {
            let key = (g.confirm, g.sig_len);
            let [member] = g.members else { continue };
            let m = member.index();
            if !g.comdat
                || m >= obj.sections.len()
                || !keys.contains(&key)
                || masks[fi].as_ref().is_some_and(|mask| mask[m])
            {
                continue;
            }
            let earlier = owners.entry(key).or_default();
            if earlier.iter().any(|&(owner, section, linkonce)| {
                linkonce && symbol_sets.matches(files, (owner, section), (fi, *member))
            }) {
                lose(&mut masks, m);
            } else {
                earlier.push((fi, *member, false));
            }
        }
        let Some(found) = found.next_if(|found| found.file.index() == fi) else {
            continue;
        };
        for hit in found.sections {
            let shndx = hit.section.index();
            if !lld && files[fi].sections[shndx].sh_flags & bald_elf_types::SHF_GROUP != 0 {
                continue;
            }
            if masks[fi].as_ref().is_some_and(|m| m[shndx]) {
                continue;
            }
            let duplicate = !seen.insert(hit.name)
                || hit.key.is_some_and(|key| {
                    let earlier = owners.entry(key).or_default();
                    if earlier.iter().any(|&(owner, section, linkonce)| {
                        !linkonce && symbol_sets.matches(files, (owner, section), (fi, hit.section))
                    }) {
                        true
                    } else {
                        earlier.push((fi, hit.section, true));
                        false
                    }
                });
            if duplicate {
                lose(&mut masks, shndx);
            }
        }
    }
    masks
}

type Owner = (usize, SectionId, bool);
#[derive(Default)]
struct Owners {
    first: Option<Owner>,
    rest: Vec<Owner>,
}
impl Owners {
    fn iter(&self) -> impl Iterator<Item = &Owner> {
        self.first.iter().chain(&self.rest)
    }
    fn push(&mut self, owner: Owner) {
        if self.first.is_none() {
            self.first = Some(owner);
        } else {
            self.rest.push(owner);
        }
    }
}
/// GNU compares names, binding, type and visibility, excluding section symbols.
/// One flat table per file avoids an allocation per candidate section.
#[derive(Default)]
struct SymbolSets<'a>(Vec<Option<FileSymbols<'a>>>);
type SectionSymbol<'a> = (SectionId, (&'a [u8], u8, u8));
struct FileSymbols<'a> {
    symbols: Vec<SectionSymbol<'a>>,
    starts: Vec<usize>,
}
impl FileSymbols<'_> {
    fn section(&self, section: SectionId) -> &[SectionSymbol<'_>] {
        &self.symbols[self.starts[section.index()]..self.starts[section.index() + 1]]
    }
}
impl<'a> SymbolSets<'a> {
    fn matches(&mut self, files: &[FileRef<'a>], left: (usize, SectionId), right: (usize, SectionId)) -> bool {
        if files[left.0].sections[left.1.index()].sh_type != files[right.0].sections[right.1.index()].sh_type {
            return false;
        }
        for key in [left, right] {
            self.0[key.0].get_or_insert_with(|| {
                let obj = files[key.0];
                let mut symbols = Vec::with_capacity(obj.symbols.len());
                let mut starts = vec![0; obj.sections.len() + 1];
                for (i, sym) in obj.symbols.iter().enumerate() {
                    if sym.sym_type() != bald_elf_types::STT_SECTION
                        && let Some(section) = obj.sym_real_section(i)
                    {
                        starts[section.index() + 1] += 1;
                        symbols.push((section, (obj.sym_name(sym), sym.st_info, sym.st_other)));
                    }
                }
                symbols.sort_unstable();
                for i in 1..starts.len() {
                    starts[i] += starts[i - 1];
                }
                FileSymbols { symbols, starts }
            });
        }
        let left = self.0[left.0].as_ref().unwrap().section(left.1);
        !left.is_empty()
            && left.iter().map(|(_, s)| s).eq(self.0[right.0].as_ref().unwrap().section(right.1).iter().map(|(_, s)| s))
    }
}
