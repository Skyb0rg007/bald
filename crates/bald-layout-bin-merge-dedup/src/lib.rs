//! SHF_MERGE prescanning and initial fragment deduplication.

use anyhow::Result;
use hashbrown::HashTable;
use rayon::prelude::*;

use bald_input_cache as cache;
use bald_input_storage::arena_slice_sparse_prefault;
use bald_input_types::FileRef;
use bald_layout_bin_classify::{PreClass, PreSec};
use bald_layout_bin_merge_core::*;
use bald_layout_bin_merge_scan::{
    MergePipeline, scan_merge_sections_dispatch, scan_merge_sections_dispatch_pipelined,
};
use bald_layout_bin_names::output_name;
use bald_layout_types::*;

/// The SHF_MERGE fragment scan, runnable ahead of binning (opaque: the
/// fragment tables are keyed to the merge-input order both sides derive
/// identically from the classification pre-pass).
pub struct Prescanned {
    pub merge_inputs: Vec<(u32, u32)>,
    pub dedup: PreDedup,
}

/// Scan AND dedup merge fragments from the pre-pass alone — for gc links
/// this runs CONCURRENTLY with the gc mark. Its scan and initial dedup depend
/// only on input contents; the completed mark is applied to those fragment
/// maps later.
pub fn prescan_merge(files: &[FileRef], pre: &PreClass) -> Result<Prescanned> {
    let mut merge_inputs: Vec<(u32, u32)> = Vec::new();
    for (fi, pfile) in pre.per_file.iter().enumerate() {
        for (shndx, class) in pfile.active.iter() {
            if matches!(class, PreSec::Merge) {
                merge_inputs.push((fi as u32, shndx as u32));
            }
        }
    }
    // The gc path's merge work is the same scan+dedup bin_core does, but it
    // was unmarked, so on a gc link (every Rust link) the phase was invisible.
    let dbg = std::env::var_os("BALD_BIN_STATS").is_some();
    let t = std::time::Instant::now();
    let scanned = scan_merge_sections_dispatch(files, &merge_inputs)?;
    let st = t.elapsed();
    let t2 = std::time::Instant::now();
    let dedup = record_and_dedup(files, &merge_inputs, scanned);
    if dbg {
        let bytes: u64 = merge_inputs
            .iter()
            .map(|&(f, sh)| files[f as usize].sections[sh as usize].sh_size)
            .sum();
        eprintln!(
            "prescan.scan: {:.3} ms  prescan.dedup: {:.3} ms  ({} sections, {:.1} MB)",
            st.as_secs_f64() * 1e3,
            t2.elapsed().as_secs_f64() * 1e3,
            merge_inputs.len(),
            bytes as f64 / 1e6
        );
    }
    Ok(Prescanned {
        merge_inputs,
        dedup,
    })
}

/// `prescan_merge` using fragment scans prepared beside archive parsing when
/// available. The global, order-sensitive dedup remains exactly where it was.
pub fn prescan_merge_pipelined(
    files: &[FileRef],
    pre: &PreClass,
    loaded_indices: &[usize],
    pipeline: &MergePipeline,
) -> Result<Prescanned> {
    let mut merge_inputs: Vec<(u32, u32)> = Vec::new();
    for (fi, pfile) in pre.per_file.iter().enumerate() {
        for (shndx, class) in pfile.active.iter() {
            if matches!(class, PreSec::Merge) {
                merge_inputs.push((fi as u32, shndx as u32));
            }
        }
    }
    let dbg = std::env::var_os("BALD_BIN_STATS").is_some();
    let t = std::time::Instant::now();
    let scanned =
        scan_merge_sections_dispatch_pipelined(files, &merge_inputs, loaded_indices, pipeline)?;
    let st = t.elapsed();
    let t2 = std::time::Instant::now();
    let dedup = record_and_dedup(files, &merge_inputs, scanned);
    if dbg {
        let bytes: u64 = merge_inputs
            .iter()
            .map(|&(f, sh)| files[f as usize].sections[sh as usize].sh_size)
            .sum();
        eprintln!(
            "prescan.scan: {:.3} ms  prescan.dedup: {:.3} ms  ({} sections, {:.1} MB)",
            st.as_secs_f64() * 1e3,
            t2.elapsed().as_secs_f64() * 1e3,
            merge_inputs.len(),
            bytes as f64 / 1e6
        );
    }
    Ok(Prescanned {
        merge_inputs,
        dedup,
    })
}

/// Hand the pass's scan tables to the warm-relink cache in ONE batch, then
/// drop the per-section cache-hit flags. Every caller of
/// `scan_merge_sections` funnels through here, so the recording is always
/// the batched (single lock pair) form.
fn record_and_strip<const OFFSETS: usize>(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    scanned: ScannedSections<OFFSETS>,
) -> DedupScans<OFFSETS> {
    cache::record_mergescan_batch(
        merge_inputs.iter().zip(scanned.sections.iter()).map(
            |(&(file_idx, shndx), &(sec, hit))| {
                (
                    files[file_idx as usize].name,
                    cache::MergeScanSec {
                        shndx,
                        nfrags: sec.0.len() as u32,
                        offsets: bytemuck::cast_slice(&sec.1[..]),
                        frags: bytemuck::cast_slice(sec.0),
                    },
                    hit,
                )
            },
        ),
    );
    DedupScans {
        sections: scanned.sections.into_iter().map(|(sec, _)| sec).collect(),
        representatives: scanned.representatives,
    }
}

pub fn record_and_dedup(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    scanned: ScannedSectionsAny,
) -> PreDedup {
    match scanned {
        ScannedSectionsAny::Small(scanned) => {
            let scans = record_and_strip(files, merge_inputs, scanned);
            PreDedup::Small(dedup_frags::<SMALL_MERGE_SHARDS, SMALL_MERGE_OFFSETS>(
                files,
                merge_inputs,
                scans,
            ))
        }
        ScannedSectionsAny::Large(scanned) => {
            let scans = record_and_strip(files, merge_inputs, scanned);
            PreDedup::Large(dedup_frags::<LARGE_MERGE_SHARDS, LARGE_MERGE_OFFSETS>(
                files,
                merge_inputs,
                scans,
            ))
        }
    }
}

/// Everything about SHF_MERGE dedup that depends only on section CONTENT:
/// the fragment scan results, and the sharded first-occurrence dedup with
/// offsets local to (canonical output name, shard). Resolution-independent
/// and gc-invariant, so it runs inside resolve's window (non-gc links) or
/// the gc mark (gc links); binning's serial tail only interns the output
/// sections and rebases the shard-local offsets. Keying the dedup groups
/// by canonical output NAME is exactly the old by-output-section keying:
/// `get_sec` interns purely by name, so name and outsec partition the
/// fragments identically — offsets come out bit-identical.
pub struct PreDedupN<const OFFSETS: usize> {
    pub scanned: Vec<ScanSec<OFFSETS>>,
    /// Canonical output names in first-occurrence (command-line) order —
    /// the same order the tail's get_sec calls intern them.
    pub names: Vec<&'static [u8]>,
    /// First-seen (sh_flags, sh_type) per name — what get_sec creation saw.
    pub name_meta: Vec<(u64, u32)>,
    /// Max input alignment per name.
    pub name_align: Vec<u64>,
    /// Name index per merge input.
    pub sec_ni: Vec<u32>,
    pub representatives: Vec<u32>,
    /// Only whole-section representatives own a fragment table. Exact
    /// duplicates share that table after it has been rebased.
    pub frag_tables: Vec<Option<&'static mut [MergeFrag]>>,
    pub shards: Vec<ShardDedup>,
    pub many_merge_frags: bool,
    /// Use the two-level u16/u32 fragment radix for the giant duplicate-heavy
    /// route selected by `long_compare`; ordinary maps keep the faster-to-build
    /// flat u32 representation.
    pub compact_merge_radix: bool,
}

pub struct ShardDedup {
    /// Deduped bytes per canonical output name.
    pub sizes: Vec<u64>,
    /// Unique fragments in monotonically increasing shard-local output
    /// order, split by canonical output name. Kept only for large links.
    pub writes: Option<Vec<Vec<MergeWrite>>>,
}

pub enum PreDedup {
    Small(PreDedupN<SMALL_MERGE_OFFSETS>),
    Large(PreDedupN<LARGE_MERGE_OFFSETS>),
}

/// Phase 2 of SHF_MERGE dedup, minus anything that needs the outsec table:
/// group merge inputs by canonical output name, then dedup fragments
/// sharded by hash — each shard walks its pre-bucketed slice of every
/// section in global (section, fragment) order and assigns SHARD-LOCAL
/// offsets in first-occurrence order, so ownership and layout are
/// functions of the input alone, not of scheduling. (A serial dedup here
/// measured ~8M instructions on a 300-object -g C++ link — .debug_str
/// duplicates the same mangled names in every object.)
fn dedup_frags<const SHARDS: usize, const OFFSETS: usize>(
    files: &[FileRef],
    merge_inputs: &[(u32, u32)],
    scans: DedupScans<OFFSETS>,
) -> PreDedupN<OFFSETS> {
    debug_assert_eq!(OFFSETS, SHARDS + 1);
    let DedupScans {
        sections: scanned,
        representatives,
    } = scans;
    let nsec = merge_inputs.len();
    let mut names: Vec<&'static [u8]> = Vec::new();
    let mut name_meta: Vec<(u64, u32)> = Vec::new();
    let mut name_align: Vec<u64> = Vec::new();
    let mut sec_ni: Vec<u32> = Vec::with_capacity(nsec);
    let mut sec_align: Vec<u64> = Vec::with_capacity(nsec);
    for &(file_idx, shndx) in merge_inputs {
        let obj = &files[file_idx as usize];
        let shdr = &obj.sections[shndx as usize];
        // output_name yields canonical constants for almost every merge
        // section, so the pointer fast path resolves repeats; the content
        // compare keeps two spellings of one name in one group (the dedup
        // below MUST group exactly as get_sec's by-content map will).
        let oname = output_name(obj.section_name(shdr));
        let ni = match names
            .iter()
            .position(|n| std::ptr::eq(*n, oname) || *n == oname)
        {
            Some(i) => i,
            None => {
                names.push(oname);
                name_meta.push((shdr.sh_flags, shdr.sh_type));
                name_align.push(1);
                names.len() - 1
            }
        };
        let align = shdr.sh_addralign.max(1);
        name_align[ni] = name_align[ni].max(align);
        sec_ni.push(ni as u32);
        sec_align.push(align);
    }
    // The fragment tables don't depend on interning order — allocate them in
    // parallel; content shards fill them below. The old zero-fill of ~1MB of
    // MergeFrag slots was most of the old serial phase's time.
    let mut frag_tables: Vec<Option<&'static mut [std::mem::MaybeUninit<MergeFrag>]>> = (0..nsec)
        .into_par_iter()
        .map(|si| {
            if representatives[si] as usize != si {
                return None;
            }
            // The shard writers below scatter by content hash. Prefault the
            // destination sequentially without filling values that every
            // fragment write will replace.
            Some(arena_slice_sparse_prefault::<MergeFrag>(
                scanned[si].0.len(),
            ))
        })
        .collect();
    let nnames = names.len();
    // Each shard writes only its own fragments' `MergeFrag` slots —
    // disjoint by construction — via the raw-pointer view below.
    struct FragTables(Vec<(*mut MergeFrag, usize)>);
    // SAFETY: shards write disjoint slots (a fragment belongs to exactly
    // one shard); the rayon barrier orders the writes before any read.
    unsafe impl Sync for FragTables {}
    impl FragTables {
        // Accessor rather than direct field indexing: precise closure
        // capture would otherwise borrow the inner Vec, sidestepping the
        // wrapper's Sync.
        fn slot(&self, si: usize) -> (*mut MergeFrag, usize) {
            self.0[si]
        }
    }
    let tables_ptr = FragTables(
        frag_tables
            .iter_mut()
            .map(|s| {
                s.as_mut().map_or((std::ptr::null_mut(), 0), |s| {
                    (s.as_mut_ptr().cast::<MergeFrag>(), s.len())
                })
            })
            .collect(),
    );
    let mut representative_frags_by_name = vec![0usize; nnames];
    for (si, scan) in scanned.iter().enumerate() {
        if representatives[si] as usize == si {
            representative_frags_by_name[sec_ni[si] as usize] += scan.0.len();
        }
    }
    let representative_frags: usize = representative_frags_by_name.iter().sum();
    const LONG_COMPARE_MIN_FRAGS: usize = 8 << 20;
    // Debug-heavy links are usually about 20-30% distinct fragments. A second
    // shape also exists: long Rust names can be mostly unique (Mise: 71%),
    // and starting those tables at 30% forces hashbrown to re-read the name
    // bytes while growing. Average fragment length separates the shapes in
    // the expanded corpus (unique-heavy > 110 B; duplicate-heavy < 80 B), so
    // reserve 75% only beyond a conservative 96-byte boundary. Both forms
    // select close to the bucket count they would eventually grow to, without
    // the old worst-case reservation for every fragment.
    let many_merge_frags = representative_frags >= 65_536;
    let unique_heavy = representative_frags >= 65_536 && {
        let representative_bytes: u64 = merge_inputs
            .iter()
            .enumerate()
            .filter(|&(si, _)| representatives[si] as usize == si)
            .map(|(_, &(file_idx, shndx))| {
                files[file_idx as usize].sections[shndx as usize].sh_size
            })
            .sum();
        representative_bytes >= representative_frags as u64 * 96
    };
    // At this scale, duplicate-heavy equality confirmations dominate the
    // dedup pass and are long enough for the two-lane comparator to amortize
    // its setup. Keep the established libc equality loop for the much more
    // common smaller or mostly-unique shapes.
    #[cfg(target_arch = "x86_64")]
    let long_compare = representative_frags >= LONG_COMPARE_MIN_FRAGS && !unique_heavy;
    #[cfg(not(target_arch = "x86_64"))]
    let long_compare = false;
    let compact_merge_radix = long_compare;
    let initial_table_capacity: Vec<usize> = representative_frags_by_name
        .iter()
        .map(|&n| {
            if unique_heavy {
                n.saturating_mul(3) / (4 * SHARDS)
            } else {
                n.saturating_mul(3) / (10 * SHARDS)
            }
        })
        .collect();
    // Every content shard walks the same merge-input list. Resolve each
    // section's immutable byte view once here instead of making as many as
    // SHARDS calls through `section_bytes` for a section whose fragments are
    // distributed across every shard. Phase 1 already validated every merge
    // input and the mappings live for the whole link.
    let merge_data: Vec<&'static [u8]> = merge_inputs
        .iter()
        .map(|&(file_idx, shndx)| {
            files[file_idx as usize]
                .section_bytes(shndx as usize)
                .expect("validated in phase 1")
        })
        .collect();
    let shards: Vec<ShardDedup> = (0..SHARDS)
        .into_par_iter()
        .map(|sh| {
            // Deduplication is independent per canonical output name. Keeping
            // that partition as separate dictionaries removes both the name
            // and the full routing hash from every random-read entry.
            let mut tables: Vec<HashTable<DedupEntry>> = initial_table_capacity
                .iter()
                .map(|&n| HashTable::with_capacity(n))
                .collect();
            let mut local = vec![0u64; nnames];
            let mut writes = many_merge_frags.then(|| {
                initial_table_capacity
                    .iter()
                    .map(|&n| Vec::with_capacity(n))
                    .collect::<Vec<_>>()
            });
            for (si, &(scan, offsets)) in scanned.iter().enumerate() {
                if representatives[si] as usize != si {
                    continue;
                }
                let own = &scan[offsets[sh] as usize..offsets[sh + 1] as usize];
                if own.is_empty() {
                    continue;
                }
                let (ptr, n) = tables_ptr.slot(si);
                let fragments = FragmentSlots { ptr, len: n };
                let ni = sec_ni[si];
                let align = sec_align[si];
                let data = merge_data[si];
                let table = &mut tables[ni as usize];
                let local = &mut local[ni as usize];
                let output = writes.as_mut().map(|w| &mut w[ni as usize]);
                if long_compare && align == 1 {
                    dedup_fragment_slice_long::<false>(
                        own, data, table, fragments, align, local, output,
                    );
                } else if long_compare {
                    dedup_fragment_slice_long::<true>(
                        own, data, table, fragments, align, local, output,
                    );
                } else if align == 1 {
                    dedup_fragment_slice::<false>(
                        own, data, table, fragments, align, local, output,
                    );
                } else {
                    dedup_fragment_slice::<true>(own, data, table, fragments, align, local, output);
                }
            }
            ShardDedup {
                sizes: local,
                writes,
            }
        })
        .collect();
    let frag_tables: Vec<Option<&'static mut [MergeFrag]>> = frag_tables
        .into_iter()
        .map(|table| {
            table.map(|table| {
                // SAFETY: each representative scan contains every fragment
                // index exactly once, the shard ranges partition that scan,
                // and the completed parallel collect above is a write barrier.
                unsafe {
                    std::slice::from_raw_parts_mut(
                        table.as_mut_ptr().cast::<MergeFrag>(),
                        table.len(),
                    )
                }
            })
        })
        .collect();
    PreDedupN {
        scanned,
        names,
        name_meta,
        name_align,
        sec_ni,
        representatives,
        frag_tables,
        shards,
        many_merge_frags,
        compact_merge_radix,
    }
}
