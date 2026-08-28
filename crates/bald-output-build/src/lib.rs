//! Copy-job construction and debug-section compression.

use rayon::prelude::*;

use bald_elf::{ELFCOMPRESS_ZLIB, ELFCOMPRESS_ZSTD, SHF_ALLOC, SHF_COMPRESSED, SHT_NOBITS};
use bald_elf_abi::Chdr;
use bald_input_cache_state as cache;
use bald_input_storage::{LinkStorage, arena_slice_uninit, arena_slice_zeroed};
use bald_input_types::{FileRef, InputSectionId, SectionId};
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_types::{Deletions, Layout, Placement};
use bald_output_apply::apply_relocations;
use bald_output_apply_types::{Job, JobSpan, RelocationLayout};
use bald_output_io::copy_bytes;
use bald_parallel_write::{UninitVec, assume_init_prefix};
use bald_resolve_types::Resolution;

/// Collect copy jobs (one per non-empty PROGBITS input section), bucketed
/// per output section. Serial on purpose: parallelizing this walk measured
/// *slower* at this size. Within one output section the walk already yields
/// ascending offsets (chunk bases grow in file order, members in section
/// order), so ordering jobs by output position is a bucket concatenation,
/// not a comparison sort — the sort was ~10% of the link's single-core
/// instructions. The one exception is the init/fini arrays, whose
/// placements were re-sorted by ctor priority; a bucket that comes out
/// non-monotonic falls back to sorting just itself (checked by the caller).
/// zlib level for --compress-debug-sections. Fixed so the deflate output is
/// deterministic — the whole link stays byte-identical across runs.
const DEBUG_COMPRESS_LEVEL: u8 = 6;

/// Compress job-assembled `.debug_*` output sections into the ELF
/// `SHF_COMPRESSED` (zlib) format, mutating `layout` in place. Runs after
/// `compute` and before `write`.
///
/// For each such section it assembles the fully-relocated bytes the write
/// phase would produce (the same copy + `apply_relocations`) into a scratch
/// buffer, deflates it, and — only when the result is smaller — rewrites the
/// section to `Elf64_Chdr ++ zlib-stream`, sets `SHF_COMPRESSED`, shrinks its
/// size, and re-flows the non-alloc file-offset suffix. Debug sections are
/// NON-ALLOC (`sh_addr == 0`), so this changes no virtual address and no
/// relocated byte of any section (cross-debug references are section-relative
/// offsets, not file offsets); only the file offsets of the non-alloc tail —
/// and, downstream, the metadata/section-header offsets the writer derives
/// from `file_data_end` — move. `SHF_MERGE` debug sections (`.debug_str`,
/// `.debug_line_str`) have no copy jobs and are left uncompressed.
///
/// Returns the blobs keyed by output-section index for the writer to emit. On
/// ANY assembly error a section is left raw: compression is an opt-in size
/// optimization, never a correctness dependency.
pub fn compress_sections<'link>(
    storage: &'link LinkStorage,
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &mut Layout<'link>,
    debug: bald_args_elf::DebugCompress,
    rules: &[(bald_version_script::Pattern, bald_args_elf::DebugCompress)],
) -> Vec<(u32, Vec<u8>)> {
    // What to do with one output section: `--compress-debug-sections` speaks
    // for `.debug*`, and a later `--compress-sections` rule overrides it —
    // including with `none`, which is how a build compresses everything but
    // one section.
    let scheme_of = |name: &[u8]| {
        let mut scheme = if name.starts_with(b".debug") {
            debug
        } else {
            bald_args_elf::DebugCompress::None
        };
        for (pat, s) in rules {
            if pat.matches(name) {
                scheme = *s;
            }
        }
        scheme
    };
    let (all_jobs, spans) = build_jobs(
        storage,
        None,
        files,
        JobLayout {
            outsecs: &layout.outsecs,
            placements: &layout.placements,
            icf_folded: &layout.icf_folded,
            deletions: &layout.deletions,
        },
        false,
        false,
    );
    // Index the spans by output section so each candidate can find its jobs.
    let mut span_of: Vec<(u32, u32)> = vec![(0, 0); layout.outsecs.len()];
    for &span in &spans {
        span_of[span.output_section.index()] = (span.start, span.len);
    }
    // Output sections that receive SHF_MERGE fragments (`.debug_str`,
    // `.debug_line_str`, `.comment`): these have no copy jobs, so they need
    // the merge path below to assemble their bytes.
    let merge_targets: std::collections::HashSet<OutputSectionId> =
        layout.merge.iter().map(|fm| fm.outsec).collect();
    let relocation_layout = RelocationLayout::from_layout(layout);
    let mut blobs: Vec<(u32, Vec<u8>)> = Vec::new();
    // Phase 1: assemble each candidate's relocated content and deflate it.
    // Purely an immutable read of `layout`.
    for (idx, osec) in layout.outsecs.iter().enumerate() {
        // Allocated sections are out: a loader reads them as they are, and
        // compressing one would be a section the program cannot use.
        if osec.flags & SHF_ALLOC != 0 || osec.is_nobits() {
            continue;
        }
        let scheme = scheme_of(&osec.name);
        if scheme == bald_args_elf::DebugCompress::None {
            continue;
        }
        let ch_type = if scheme == bald_args_elf::DebugCompress::Zstd {
            ELFCOMPRESS_ZSTD
        } else {
            ELFCOMPRESS_ZLIB
        };
        let (jstart, jlen) = span_of[idx];
        let jobs = &all_jobs[jstart as usize..(jstart + jlen) as usize];
        let output_section = OutputSectionId::from_usize(idx);
        let is_merge = merge_targets.contains(&output_section);
        if jobs.is_empty() && !is_merge {
            continue; // no content
        }
        let mut scratch = vec![0u8; osec.size as usize];
        let mut ok = true;
        // Job-assembled sections (.debug_info, .debug_line, …): copy + relocate.
        for job in jobs {
            let rel = (job.out_off - osec.offset) as usize;
            let obj = &files[job.section.file().index()];
            let shndx = job.section.section().index();
            let Ok(src) = obj.section_bytes(shndx) else {
                ok = false;
                break;
            };
            let dst = &mut scratch[rel..rel + job.size as usize];
            copy_bytes(dst, &layout.deletions.relaxed(job.section, src));
            if apply_relocations(job, dst, obj, resolution, &relocation_layout, src).is_err() {
                ok = false;
                break;
            }
        }
        // SHF_MERGE debug sections (.debug_str, .debug_line_str): the owning
        // occurrence of each deduplicated fragment writes its bytes (merge
        // strings carry no relocations), mirroring the writer's merge loop —
        // so the assembled buffer matches what `write` would have emitted.
        if ok && is_merge {
            for (&section, fm) in layout.merge_inputs.iter().zip(layout.merge.iter()) {
                if fm.outsec != output_section || !fm.owns_fragments() {
                    continue;
                }
                let Ok(data) =
                    files[section.file().index()].section_bytes(section.section().index())
                else {
                    ok = false;
                    break;
                };
                for f in fm.fragments() {
                    if !f.owned {
                        continue;
                    }
                    let d = f.out_off as usize;
                    scratch[d..d + f.len as usize]
                        .copy_from_slice(&data[f.in_off as usize..(f.in_off + f.len) as usize]);
                }
            }
        }
        if !ok {
            continue;
        }
        // A fixed level/algorithm keeps the deflate/zstd stream deterministic,
        // so the whole link stays byte-identical across runs.
        let stream = if scheme == bald_args_elf::DebugCompress::Zstd {
            ruzstd::encoding::compress_to_vec(
                &scratch[..],
                ruzstd::encoding::CompressionLevel::Fastest,
            )
        } else {
            miniz_oxide::deflate::compress_to_vec_zlib(&scratch, DEBUG_COMPRESS_LEVEL)
        };
        let chdr = Chdr {
            ch_type,
            ch_reserved: 0,
            ch_size: osec.size,       // uncompressed length
            ch_addralign: osec.align, // ORIGINAL alignment
        };
        let mut blob = Vec::with_capacity(24 + stream.len());
        blob.extend_from_slice(bytemuck::bytes_of(&chdr));
        blob.extend_from_slice(&stream);
        // GNU ld's rule: keep it only if it shrank. A section that would grow
        // stays raw (no flag), so its normal copy jobs still run in `write`.
        if (blob.len() as u64) < osec.size {
            blobs.push((idx as u32, blob));
        }
    }
    if blobs.is_empty() {
        return blobs;
    }
    // Phase 2: rewrite the compressed sections' geometry.
    for (idx, blob) in &blobs {
        let osec = &mut layout.outsecs[*idx as usize];
        osec.flags |= SHF_COMPRESSED;
        osec.size = blob.len() as u64;
    }
    // Phase 3: re-flow the non-alloc file-offset suffix, mirroring the layout
    // pass. The first non-alloc section's offset is unchanged (nothing before
    // it shrank), so anchor the cursor there and re-place the rest.
    let order = layout.order.clone();
    let mut cursor: Option<u64> = None;
    for i in order {
        let osec = &mut layout.outsecs[i.index()];
        if osec.flags & SHF_ALLOC != 0 {
            continue;
        }
        if osec.is_nobits() {
            if let Some(c) = cursor {
                osec.offset = c;
            }
            continue;
        }
        let c = cursor.unwrap_or(osec.offset);
        let o = align_up(c, osec.align.max(1));
        osec.offset = o;
        cursor = Some(o + osec.size);
    }
    if let Some(c) = cursor {
        layout.file_data_end = c;
    }
    blobs
}

/// Build the copy jobs, grouped by output section, ascending in file order
/// within each group — the flat list the write phase consumes, plus one span
/// one [`JobSpan`] per non-empty group in ascending output-offset order.
///
/// This is a counting sort in three stages. Stage 1 fans out over input
/// files: each file's kept sections become jobs in an arena slice, tagged
/// with their output section and counted per output section. Stage 2 turns
/// those per-file counts into exact destination slots (the prefix pass) —
/// files × outsecs of integer adds, tens of microseconds. Stage 3 scatters
/// every file's jobs straight into their final positions, in parallel and
/// with no intermediate per-section vectors to append.
///
/// The serial push-then-append form this replaces was measured at 2-3 ms on
/// the mold self-link and, being serial, got *slower* as the pool grew (the
/// idle workers yield-spin around it: 2.07 ms at 1 thread, 3.26 ms at 32).
/// The 4-core-era note that this loop was not worth parallelizing was true
/// there and is not true on a many-core host.
#[derive(Clone, Copy)]
pub struct JobLayout<'a, 'link> {
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub icf_folded: &'a rustc_hash::FxHashSet<InputSectionId>,
    pub deletions: &'a Deletions,
}

pub fn build_jobs<'link>(
    storage: &'link LinkStorage,
    cache_session: cache::CacheRef<'_>,
    files: &[FileRef<'link>],
    layout: JobLayout<'_, 'link>,
    record: bool,
    in_place_cursors: bool,
) -> (Vec<Job>, Vec<JobSpan>) {
    let nsec = layout.outsecs.len();
    let record = record && cache_session.is_some();
    #[repr(transparent)]
    #[derive(Clone, Copy)]
    struct InlineU32(u32);

    impl InlineU32 {
        const RECOMPUTE: Self = Self(u32::MAX);

        #[inline]
        fn new(value: u64) -> Self {
            u32::try_from(value).map_or(Self::RECOMPUTE, Self)
        }

        #[inline]
        fn resolve(self, recompute: impl FnOnce() -> u64) -> u64 {
            if self.0 == Self::RECOMPUTE.0 {
                recompute()
            } else {
                self.0 as u64
            }
        }
    }

    #[derive(Clone, Copy)]
    struct StagedJob {
        shndx: u32,
        out_off: InlineU32,
        size: InlineU32,
        outsec: OutputSectionId,
    }
    const _: [(); 16] = [(); std::mem::size_of::<StagedJob>()];

    // Stage 1: per-file job lists (section order) + per-output-section counts.
    let per_file: Vec<(&[StagedJob], &[u32])> = files
        .par_iter()
        .enumerate()
        .map(|(file_idx, obj)| {
            // Most input sections do not become copy jobs. Leave the backing
            // table uninitialized and write the compact prefix once instead
            // of filling a slot per section before overwriting it.
            let out = arena_slice_uninit::<StagedJob>(storage, obj.sections.len());
            let counts = arena_slice_zeroed::<u32>(storage, nsec);
            let mut n = 0usize;
            let mut file_jobs: Vec<(SectionId, u64, u64)> = Vec::new();
            for (shndx, shdr) in obj.sections.iter().enumerate() {
                let p = &layout.placements[file_idx][shndx];
                let Some(output_section) = p.out_sec.output_section() else {
                    continue;
                };
                if shdr.sh_type == SHT_NOBITS
                    || shdr.sh_size == 0
                    // --icf: a folded placement aliases its representative's
                    // range; the representative's job writes the bytes.
                    || (!layout.icf_folded.is_empty()
                        && layout
                            .icf_folded
                            .contains(&InputSectionId::from_usize(file_idx, shndx)))
                {
                    continue;
                }
                let osec = &layout.outsecs[output_section.index()];
                if osec.is_nobits() {
                    continue;
                }
                // A compressed .debug_* section's bytes come from its pre-built
                // blob (memcpy'd in content_side), not from per-input-section
                // copy jobs — skip them so nothing writes the uncompressed image.
                if osec.flags & SHF_COMPRESSED != 0 {
                    continue;
                }
                let out_off = osec.offset + p.offset;
                // riscv relaxation shrinks the copied span (0 elsewhere).
                let size = obj.section_geometry(shndx).0
                    - layout
                        .deletions
                        .total(InputSectionId::from_usize(file_idx, shndx));
                out[n].write(StagedJob {
                    shndx: shndx as u32,
                    // The routed outputs are below 4 GiB. Preserve the
                    // general ELF case with a recompute sentinel instead of
                    // widening every one of a million ordinary records.
                    out_off: InlineU32::new(out_off),
                    // Preserve support for enormous ELF sections without
                    // making every ordinary staged job carry eight-byte size.
                    // The sentinel is recomputed once during scatter.
                    size: InlineU32::new(size),
                    outsec: output_section,
                });
                counts[output_section.index()] += 1;
                n += 1;
                if record {
                    file_jobs.push((SectionId::from_usize(shndx), out_off, size));
                }
            }
            if record && !file_jobs.is_empty() {
                cache::record_jobs(cache_session, obj.name, file_jobs);
            }
            // SAFETY: slots 0..n were each initialized exactly once above;
            // slots n.. are never exposed.
            let out = unsafe { assume_init_prefix(out, n) };
            (out, &counts[..])
        })
        .collect();
    // Stage 2: totals per output section, group order, and each file's start
    // slot within each group.
    let mut totals = vec![0u32; nsec];
    for (_, counts) in &per_file {
        for (s, &c) in counts.iter().enumerate() {
            totals[s] += c;
        }
    }
    let mut order: Vec<OutputSectionId> = (0..nsec)
        .filter(|&i| totals[i] > 0)
        .map(OutputSectionId::from_usize)
        .collect();
    order.sort_unstable_by_key(|&section| layout.outsecs[section.index()].offset);
    let mut spans: Vec<JobSpan> = Vec::with_capacity(order.len());
    // Per-outsec base slot; unreached sections keep 0 and are never scattered.
    let mut base = vec![0u32; nsec];
    let mut cursor = 0u32;
    for &section in &order {
        base[section.index()] = cursor;
        spans.push(JobSpan {
            output_section: section,
            start: cursor,
            len: totals[section.index()],
        });
        cursor += totals[section.index()];
    }
    let total_jobs = cursor as usize;
    // starts[file * nsec + outsec]: where this file's run for that section
    // begins. Files are walked in command-line order so the runs concatenate
    // in file order, matching the serial build.
    let mut starts = vec![0u32; files.len() * nsec];
    for (f, (_, counts)) in per_file.iter().enumerate() {
        let row = f * nsec;
        for (s, &c) in counts.iter().enumerate() {
            starts[row + s] = base[s];
            base[s] += c;
        }
    }
    // Stage 3: scatter into the flat list. Each file writes a disjoint set of
    // slots (the prefix sums make that so), and every slot in 0..total_jobs is
    // written exactly once, so the vector is fully initialized on return.
    let mut jobs = UninitVec::<Job>::new(total_jobs);
    let job_out = jobs.writer();
    if in_place_cursors {
        let starts_view = bald_parallel_write::SharedMut::new(&mut starts);
        per_file.par_iter().enumerate().for_each(|(f, (list, _))| {
            // Reuse the prefix table as this file's mutable cursors. Copying
            // each row into a temporary Vec caused one allocation per object
            // just as the many-object write path was trying to start.
            // SAFETY: each file owns one distinct `nsec`-element row.
            let cur = unsafe { starts_view.range(f * nsec..(f + 1) * nsec) };
            for &staged in list.iter() {
                let sec = staged.outsec;
                let slot = cur[sec.index()];
                cur[sec.index()] += 1;
                let osec = &layout.outsecs[sec.index()];
                let out_off = staged.out_off.resolve(|| {
                    let placement = &layout.placements[f][staged.shndx as usize];
                    osec.offset + placement.offset
                });
                let size = staged.size.resolve(|| {
                    files[f].section_geometry(staged.shndx as usize).0
                        - layout
                            .deletions
                            .total(InputSectionId::from_u32(f as u32, staged.shndx))
                });
                let job = Job {
                    section: InputSectionId::from_u32(f as u32, staged.shndx),
                    out_off,
                    size,
                    addr: osec.addr + out_off - osec.offset,
                };
                // SAFETY: `slot` is this file's next reserved slot for `sec`,
                // inside the section's span and inside the allocation.
                unsafe { job_out.write(slot as usize, job) };
            }
        });
    } else {
        per_file.par_iter().enumerate().for_each(|(f, (list, _))| {
            let mut cur: Vec<u32> = starts[f * nsec..(f + 1) * nsec].to_vec();
            for &staged in list.iter() {
                let sec = staged.outsec;
                let slot = cur[sec.index()];
                cur[sec.index()] += 1;
                let osec = &layout.outsecs[sec.index()];
                let out_off = staged.out_off.resolve(|| {
                    let placement = &layout.placements[f][staged.shndx as usize];
                    osec.offset + placement.offset
                });
                let size = staged.size.resolve(|| {
                    files[f].section_geometry(staged.shndx as usize).0
                        - layout
                            .deletions
                            .total(InputSectionId::from_u32(f as u32, staged.shndx))
                });
                let job = Job {
                    section: InputSectionId::from_u32(f as u32, staged.shndx),
                    out_off,
                    size,
                    addr: osec.addr + out_off - osec.offset,
                };
                // SAFETY: `slot` is this file's next reserved slot for `sec`,
                // inside the section's span and inside the allocation.
                unsafe { job_out.write(slot as usize, job) };
            }
        });
    }
    // SAFETY: the section/file prefix sums partition every slot below
    // `total_jobs`, and each staged job advances exactly one cursor.
    let jobs = unsafe { jobs.assume_init() };
    (jobs, spans)
}

pub fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}
