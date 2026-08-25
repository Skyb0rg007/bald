use anyhow::{Result, bail};
use rayon::prelude::*;

use bald_elf::*;
use bald_input_cache as cache;
use bald_input_types::FileRef;
use bald_layout_types::{DROPPED, EH_FRAME_SEC, FragMap, GotTarget, Layout, MERGE_SEC};
use bald_output_apply::{Job, apply_relocations, write32};
use bald_output_build::align_up;
use bald_output_io::copy_bytes;
use bald_output_patch::{DIGEST_CHUNK, DigestPartial, digest_chunk_partial};
use bald_resolve::Resolution;

const MERGE_OVERLAP_MIN_BYTES: u64 = 40 << 20;

struct ContentView(*mut u8, usize);
unsafe impl Sync for ContentView {}

impl ContentView {
    fn raw_parts(&self) -> (*mut u8, usize) {
        (self.0, self.1)
    }
}

pub struct ContentRequest<'a> {
    pub files: &'a [FileRef],
    pub resolution: &'a Resolution,
    pub layout: &'a Layout,
    pub jobs: &'a [Job],
    pub spans: &'a [(u32, u32, u32)],
    pub job_gaps: &'a [(u32, u32)],
    pub reused: bool,
    pub prepared_covers_output: bool,
    pub retained_merge_bytes: u64,
    pub ordered_chunk_bytes: Option<u64>,
    pub early_digest_discard: bool,
    pub boundary_chunk: usize,
    pub early_partials: &'a [std::sync::Mutex<Option<DigestPartial>>],
    pub debug_blobs: &'a [(u32, Vec<u8>)],
    pub dbg: bool,
}

pub fn write_content(request: ContentRequest<'_>, out: &mut [u8]) -> Result<()> {
    let ContentRequest {
        files,
        resolution,
        layout,
        jobs,
        spans,
        job_gaps,
        reused,
        prepared_covers_output,
        retained_merge_bytes,
        ordered_chunk_bytes,
        early_digest_discard,
        boundary_chunk,
        early_partials,
        debug_blobs,
        dbg,
    } = request;
    let copy_err = std::sync::Mutex::new(None);
    let content_view = ContentView(out.as_mut_ptr(), out.len());
    let ct0 = std::time::Instant::now();
    let (ptr, len) = content_view.raw_parts();
    // SAFETY: this arm owns input content and its padding ranges.
    let out = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
    // Beside the copies, not before them: the padding ranges are
    // disjoint from every job's, so the work overlaps instead of adding
    // to the phase.
    // On a REUSED inode the copy jobs also re-zero their padding (the
    // previous output's bytes are still there), which is the same range
    // this fills — so there the fill waits until they are done rather
    // than racing them for it.
    let (_, r) = rayon::join(
        || {
            if !reused {
                let (ptr, len) = content_view.raw_parts();
                // SAFETY: padding ranges do not overlap copy jobs.
                bald_output_code_fill::write_code_fill(
                    unsafe { std::slice::from_raw_parts_mut(ptr, len) },
                    files,
                    layout,
                )
            }
        },
        || -> Result<()> {
            // Validate that job output ranges are disjoint and ascending — the
            // parallel loop below hands each job a raw sub-slice, and this check is
            // what makes those slices non-overlapping. (Materializing one &mut [u8]
            // per job via split_at_mut was ~60k serial iterations plus a Vec on a
            // large link; the ranges are the same either way. Fresh mmap pages are
            // zero, so padding gaps need no explicit fill.)
            let mut consumed = 0u64;
            for job in jobs {
                let Some(end) = job.out_off.checked_add(job.size) else {
                    bail!("internal error: overlapping output ranges");
                };
                if job.out_off < consumed || end > out.len() as u64 {
                    bail!("internal error: overlapping output ranges");
                }
                consumed = end;
            }
            let out_base = out.as_mut_ptr() as usize;
            let job_gaps = &job_gaps;
            let run_job = |job: &Job, gap: Option<(u32, u32)>| {
                // Reused inode: this job also re-zeroes its section-internal
                // padding — the gap before it, and (for a section's last job)
                // the tail up to the section end, which merge fragments may
                // later overwrite (ordered: they run after this loop in this
                // same closure). Gaps are disjoint from every job span and
                // from every other job's gaps by construction.
                if let Some((lead, trail)) = gap {
                    unsafe {
                        if lead > 0 {
                            std::ptr::write_bytes(
                                (out_base + job.out_off as usize - lead as usize) as *mut u8,
                                0,
                                lead as usize,
                            );
                        }
                        if trail > 0 {
                            std::ptr::write_bytes(
                                (out_base + (job.out_off + job.size) as usize) as *mut u8,
                                0,
                                trail as usize,
                            );
                        }
                    }
                }
                // SAFETY: ranges validated disjoint and in-bounds above.
                let dst = unsafe {
                    std::slice::from_raw_parts_mut(
                        (out_base + job.out_off as usize) as *mut u8,
                        job.size as usize,
                    )
                };
                let r = (|| -> Result<()> {
                    let obj = &files[job.file as usize];
                    let shndx = job.shndx as usize;
                    // Relaxed sections copy their compacted image (deleted instruction
                    // bytes removed); every other section copies verbatim. Sections
                    // average well under 100 bytes on many-object links, so the copy
                    // goes through a call-free word loop below a size cutoff — the
                    // memcpy PLT call and dispatch dominated at these lengths.
                    let src = obj.section_bytes(shndx)?;
                    copy_bytes(dst, &layout.deletions.relaxed(job.file, shndx as u32, src));
                    apply_relocations(job, dst, obj, resolution, layout, src)
                })();
                if let Err(e) = r {
                    // Poison is not propagated here or anywhere else in this file: a poisoned
                    // lock means another thread ALREADY panicked, and unwrapping would bury
                    // that first failure under a second one. Take the guard and let the
                    // original error surface.
                    *copy_err
                        .lock()
                        .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(e);
                }
            };
            let retained_merge_writes = layout
                .merge_writes
                .iter()
                .map(|group| group.writes.len())
                .sum::<usize>();
            // Prepared outputs with a substantial retained merge stream have
            // enough independent copy and merge work to hide one behind the
            // other. Route on the work itself rather than total output size: the
            // latter mixed merge-light 110 MiB links with merge-heavy peers while
            // saying nothing about the competing task tree.
            let overlap_merge = !reused
                && prepared_covers_output
                && retained_merge_bytes >= MERGE_OVERLAP_MIN_BYTES;
            // A second profitable shape sits below the size gate: compact Rust
            // executables with a six-figure retained merge stream. Their 5-10 ms
            // merge tail is large beside the copy, yet their <=64 MiB mappings do
            // not create the page-cache contention that made unconditional small
            // overlap lose on older workloads.
            let small_fragment_overlap =
                !reused && out.len() <= 64 << 20 && retained_merge_writes >= 100_000;
            let overlap_merge = overlap_merge || small_fragment_overlap;
            let split_merge_chunk = overlap_merge.then_some(4096usize);
            let write_retained_merge = || {
                // Each retained group targets a SHF_MERGE output section. Fresh
                // copy jobs explicitly exclude MERGE_SEC, so this may run beside
                // their writer without sharing an output byte. Reused outputs do
                // not take this path: their inline gap clearing can cover ranges
                // that merge fragments subsequently fill.
                layout.merge_writes.par_iter().for_each(|group| {
                    let osec = &layout.outsecs[group.outsec as usize];
                    if osec.flags & SHF_COMPRESSED != 0 {
                        return;
                    }
                    let base = osec.offset as usize;
                    let write_chunk = |writes: &[bald_layout_types::MergeWrite]| {
                        for write in writes {
                            let dst = base + write.out_off as usize;
                            // SAFETY: dedup assigns each owner a distinct range
                            // inside its output section; groups partition owners,
                            // and chunks partition a group's ordered write stream.
                            let dst = unsafe {
                                std::slice::from_raw_parts_mut(
                                    (out_base + dst) as *mut u8,
                                    write.len as usize,
                                )
                            };
                            copy_bytes(dst, write.bytes());
                        }
                    };
                    if let Some(chunk) = split_merge_chunk.filter(|&n| group.writes.len() > n * 2) {
                        group.writes.par_chunks(chunk).for_each(write_chunk);
                    } else {
                        write_chunk(&group.writes);
                    }
                    if early_digest_discard {
                        // A retained group owns one contiguous shard range of a
                        // merge output section. Once all of its fragment writes
                        // have joined, every full digest chunk strictly inside
                        // that range is final (the rare alignment gaps remain the
                        // fresh mapping's required zero bytes). Hash and release
                        // those pages here while they are hot; otherwise the final
                        // digest pass faults the large debug-string tail back in.
                        let first = &group.writes[0];
                        let last = group.writes.last().unwrap();
                        let first_byte = base + first.out_off as usize;
                        let end_byte = base + last.out_off as usize + last.len as usize;
                        let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
                        let end_chunk = (end_byte / DIGEST_CHUNK).min(boundary_chunk);
                        if end_chunk > first_chunk {
                            let byte_start = first_chunk * DIGEST_CHUNK;
                            let bytes = unsafe {
                                std::slice::from_raw_parts(
                                    (out_base + byte_start) as *const u8,
                                    (end_chunk - first_chunk) * DIGEST_CHUNK,
                                )
                            };
                            for (k, chunk) in bytes.chunks(DIGEST_CHUNK).enumerate() {
                                *early_partials[first_chunk + k]
                                    .lock()
                                    .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                    Some(digest_chunk_partial(first_chunk + k, chunk));
                            }
                            #[cfg(target_os = "linux")]
                            unsafe {
                                libc::madvise(
                                    (out_base + byte_start) as *mut libc::c_void,
                                    bytes.len(),
                                    libc::MADV_DONTNEED,
                                );
                            }
                        }
                    }
                });
            };
            if reused {
                jobs.par_iter()
                    .enumerate()
                    .for_each(|(ji, job)| run_job(job, job_gaps.get(ji).copied()));
            } else if let Some(chunk_bytes) = ordered_chunk_bytes {
                let mut pieces = Vec::<(usize, usize, usize)>::new();
                let mut span_piece_counts = Vec::with_capacity(spans.len());
                for (span_idx, &(_, start, len)) in spans.iter().enumerate() {
                    let end = start as usize + len as usize;
                    let mut first = start as usize;
                    let mut count = 0usize;
                    while first < end {
                        let base = jobs[first].out_off;
                        let mut next = first + 1;
                        while next < end
                            && jobs[next].out_off + jobs[next].size - base <= chunk_bytes
                        {
                            next += 1;
                        }
                        pieces.push((span_idx, first, next));
                        count += 1;
                        first = next;
                    }
                    span_piece_counts.push(count);
                }
                let span_pieces_left: Vec<std::sync::atomic::AtomicUsize> = span_piece_counts
                    .into_iter()
                    .map(std::sync::atomic::AtomicUsize::new)
                    .collect();
                let finish_section_digest = early_digest_discard;
                let run_ordered = || {
                    pieces.par_iter().for_each(|&(span_idx, start, end)| {
                        for job in &jobs[start..end] {
                            run_job(job, None);
                        }
                        if early_digest_discard {
                            let first_byte = jobs[start].out_off as usize;
                            let end_byte = (jobs[end - 1].out_off + jobs[end - 1].size) as usize;
                            let first_chunk = first_byte.div_ceil(DIGEST_CHUNK).max(1);
                            let end_chunk = (end_byte / DIGEST_CHUNK).min(boundary_chunk);
                            if end_chunk > first_chunk {
                                let byte_start = first_chunk * DIGEST_CHUNK;
                                let bytes = unsafe {
                                    std::slice::from_raw_parts(
                                        (out_base + byte_start) as *const u8,
                                        (end_chunk - first_chunk) * DIGEST_CHUNK,
                                    )
                                };
                                for (k, chunk) in bytes.chunks(DIGEST_CHUNK).enumerate() {
                                    *early_partials[first_chunk + k]
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner()) =
                                        Some(digest_chunk_partial(first_chunk + k, chunk));
                                }
                                #[cfg(target_os = "linux")]
                                unsafe {
                                    libc::madvise(
                                        (out_base + byte_start) as *mut libc::c_void,
                                        bytes.len(),
                                        libc::MADV_DONTNEED,
                                    );
                                }
                            }
                            if finish_section_digest
                                && layout.outsecs[spans[span_idx].0 as usize].flags & SHF_ALLOC == 0
                                && span_pieces_left[span_idx]
                                    .fetch_sub(1, std::sync::atomic::Ordering::AcqRel)
                                    == 1
                            {
                                // All jobs targeting this output section are now
                                // complete. Fill only digest chunks that crossed a
                                // scheduling-piece boundary; chunks wholly inside
                                // a piece were handled above by its worker.
                                let (outsec, _, _) = spans[span_idx];
                                let osec = &layout.outsecs[outsec as usize];
                                let first_chunk =
                                    (osec.offset as usize).div_ceil(DIGEST_CHUNK).max(1);
                                let end_chunk = ((osec.offset + osec.size) as usize / DIGEST_CHUNK)
                                    .min(boundary_chunk);
                                for (chunk, partial_lock) in early_partials
                                    .iter()
                                    .enumerate()
                                    .take(end_chunk)
                                    .skip(first_chunk)
                                {
                                    let mut partial = partial_lock
                                        .lock()
                                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                                    if partial.is_none() {
                                        let byte_start = chunk * DIGEST_CHUNK;
                                        let bytes = unsafe {
                                            std::slice::from_raw_parts(
                                                (out_base + byte_start) as *const u8,
                                                DIGEST_CHUNK,
                                            )
                                        };
                                        *partial = Some(digest_chunk_partial(chunk, bytes));
                                        #[cfg(target_os = "linux")]
                                        unsafe {
                                            libc::madvise(
                                                (out_base + byte_start) as *mut libc::c_void,
                                                DIGEST_CHUNK,
                                                libc::MADV_DONTNEED,
                                            );
                                        }
                                    }
                                }
                            }
                        }
                    });
                };
                if overlap_merge {
                    rayon::join(run_ordered, write_retained_merge);
                } else {
                    run_ordered();
                }
            } else {
                // Fresh mappings need no globally ordered job list. Walk each
                // file's section/placement arrays densely and copy immediately:
                // this is the same filter/build work as build_jobs stage 1, but
                // it now overlaps the independent dynamic/eh and metadata arms,
                // and stages 2/3 plus the temporary flat job vector disappear.
                let run_fresh_jobs = || {
                    let record = cache::enabled();
                    let run_file = |file_idx: usize, obj: FileRef| {
                        let mut file_jobs: Vec<(u32, u64, u64)> = Vec::new();
                        for (shndx, shdr) in obj.sections.iter().enumerate() {
                            let p = &layout.placements[file_idx][shndx];
                            if p.out_sec == DROPPED
                                || p.out_sec == EH_FRAME_SEC
                                || p.out_sec == MERGE_SEC
                                || shdr.sh_type == SHT_NOBITS
                                || shdr.sh_size == 0
                                || (!layout.icf_folded.is_empty()
                                    && layout.icf_folded.contains(&(file_idx as u32, shndx as u32)))
                            {
                                continue;
                            }
                            let osec = &layout.outsecs[p.out_sec as usize];
                            if osec.is_nobits() || osec.flags & SHF_COMPRESSED != 0 {
                                continue;
                            }
                            let out_off = osec.offset + p.offset;
                            let size = obj.section_geometry(shndx).0
                                - layout.deletions.total(file_idx as u32, shndx as u32);
                            let job = Job {
                                file: file_idx as u32,
                                shndx: shndx as u32,
                                out_off,
                                size,
                                addr: osec.addr + p.offset,
                            };
                            if record {
                                file_jobs.push((shndx as u32, out_off, size));
                            }
                            run_job(&job, None);
                        }
                        if record && !file_jobs.is_empty() {
                            cache::record_jobs(obj.name, file_jobs);
                        }
                    };
                    // The indexed walk preserves useful output-page locality, but a
                    // single very large archive member near its end can become an
                    // indivisible relocation tail. Start the largest input beside
                    // the two ordered halves so it cannot sit behind them. Input byte
                    // length is already available and was the best cheap predictor of
                    // that tail; small links and sub-2 MiB maxima keep the plain walk.
                    let heavy = (files.len() >= 64)
                        .then(|| {
                            files
                                .iter()
                                .enumerate()
                                .max_by_key(|(_, obj)| obj.data.len())
                                .unwrap()
                        })
                        .filter(|(_, obj)| obj.data.len() >= 2 << 20);
                    if let Some((heavy_idx, &heavy_obj)) = heavy {
                        if dbg {
                            eprintln!(
                                "write.heavy: index={heavy_idx} bytes={} {}",
                                heavy_obj.data.len(),
                                heavy_obj.name
                            );
                        }
                        let (before, from_heavy) = files.split_at(heavy_idx);
                        let after = &from_heavy[1..];
                        rayon::join(
                            || run_file(heavy_idx, heavy_obj),
                            || {
                                rayon::join(
                                    || {
                                        before
                                            .par_iter()
                                            .enumerate()
                                            .for_each(|(i, &obj)| run_file(i, obj));
                                    },
                                    || {
                                        after
                                            .par_iter()
                                            .enumerate()
                                            .for_each(|(i, &obj)| run_file(heavy_idx + 1 + i, obj));
                                    },
                                );
                            },
                        );
                    } else {
                        files
                            .par_iter()
                            .enumerate()
                            .for_each(|(i, &obj)| run_file(i, obj));
                    }
                };
                if overlap_merge {
                    rayon::join(run_fresh_jobs, write_retained_merge);
                } else {
                    run_fresh_jobs();
                }
            }
            if reused {
                let (ptr, len) = content_view.raw_parts();
                // SAFETY: copy jobs have finished before reused padding is filled.
                bald_output_code_fill::write_code_fill(
                    unsafe { std::slice::from_raw_parts_mut(ptr, len) },
                    files,
                    layout,
                );
            }
            if dbg {
                eprintln!(
                    "write.content.copy: {:.3} ms",
                    ct0.elapsed().as_secs_f64() * 1e3
                );
            }
            // --- GOT contents (absolute addresses; no dynamic relocations in a
            // static executable).
            if let Some(got_sec) = layout.got_sec {
                let osec = &layout.outsecs[got_sec as usize];
                let tls_base = layout.tls.map(|t| t.vaddr).unwrap_or(0);
                let target_value = |t: GotTarget| -> u64 {
                    match t {
                        GotTarget::Global(gidx) => resolution.globals[gidx as usize].value,
                        GotTarget::Local(f, s) => layout.values[f as usize][s as usize],
                    }
                };
                let dynamic_target = |t: GotTarget| -> bool {
                    matches!(t, GotTarget::Global(gidx) if matches!(
                        resolution.globals[gidx as usize].def,
                        bald_resolve::Definition::Dynamic { .. }
                    ))
                };
                // A slot is one target word wide, and the value is written
                // at that width: an i386 GOT of 8-byte entries would be a
                // table the code indexes straight past.
                let word = layout.arch.word_size() as usize;
                let put = |out: &mut [u8], at: usize, v: u64| {
                    out[at..at + word].copy_from_slice(&v.to_le_bytes()[..word]);
                };
                for &(entry, goff) in &layout.got.entries {
                    let off = (osec.offset + goff) as usize;
                    match entry {
                        bald_layout_types::GotEntry::Addr(t) => {
                            put(out, off, target_value(t));
                        }
                        // Loader-filled TP offsets stay zero: every one in a shared
                        // library (the module's TP offset is a load-time fact) and
                        // the imported-thread-local ones in executables (TPOFF64).
                        bald_layout_types::GotEntry::TpOff(t) => {
                            if !(layout.shared || dynamic_target(t)) {
                                let v = target_value(t).wrapping_sub(layout.tp_addr);
                                put(out, off, v);
                            }
                        }
                        // tls_index: the module id is always loader-filled
                        // (DTPMOD64); the offset half is a link-time constant for
                        // module-local symbols, loader-filled (DTPOFF64) otherwise.
                        bald_layout_types::GotEntry::TlsIndex(t) => {
                            let interposable = dynamic_target(t)
                                || matches!(
                                    (t, layout.dynamic.as_ref()),
                                    (GotTarget::Global(g), Some(d)) if d.preemptible.contains(&g)
                                );
                            if !interposable {
                                let v = target_value(t)
                                    .wrapping_sub(tls_base)
                                    .wrapping_sub(layout.arch.dtv_bias());
                                put(out, off + word, v);
                            }
                        }
                        bald_layout_types::GotEntry::TlsLdIndex => {}
                        // Descriptor entries (resolver ptr + argument) are entirely
                        // loader-written via R_X86_64_TLSDESC.
                        bald_layout_types::GotEntry::TlsDesc(_) => {}
                    }
                }
            }

            if dbg {
                eprintln!(
                    "write.content.got: {:.3} ms",
                    ct0.elapsed().as_secs_f64() * 1e3
                );
            }
            // --- Deduplicated SHF_MERGE fragments. Only the owning occurrence (the
            // input that first defined each distinct fragment) writes the bytes;
            // duplicates would overwrite identical content for nothing — on a
            // many-object link, thousands of identical `.comment` fragments.
            // Every owned fragment writes a distinct output range — dedup leaves
            // exactly one owner per distinct fragment — so the inputs can be walked
            // in parallel. On a debug link this is thousands of .debug_str sections
            // and was the largest serial block left in the write phase.
            // Entries with nothing to write are dropped while collecting, so the fan
            // out is over sections that actually copy bytes — a 2000-object link has
            // thousands of `.comment` inputs and one owner among them.
            if !layout.merge_writes.is_empty() {
                // Large links retain the deduplicator's owner-only streams. Each
                // group is one output section's contiguous content-shard range,
                // so its writes are ordered and disjoint from every other group.
                // This avoids rediscovering owners in millions of fragment-map
                // records and replaces hash-scattered output faults with streams.
                if !overlap_merge {
                    write_retained_merge();
                }
            } else {
                let merge_inputs: Vec<(&(u32, u32), &FragMap)> = layout
                    .merge_inputs
                    .iter()
                    .zip(layout.merge.iter())
                    .filter(|(_, fm)| {
                        // A compressed .debug_str/.debug_line_str section's bytes
                        // come from its prebuilt blob (below), not the merge
                        // fragments — skip it so uncompressed strings cannot
                        // overwrite the blob.
                        layout.outsecs[fm.outsec as usize].flags & SHF_COMPRESSED == 0
                            && fm.owns_fragments()
                            && fm.fragments().iter().any(|f| f.owned)
                    })
                    .collect();
                let write_merge = |((file_idx, shndx), fm): &(&(u32, u32), &FragMap),
                                   split: bool|
                 -> Result<()> {
                    let osec = &layout.outsecs[fm.outsec as usize];
                    let data = files[*file_idx as usize].section_bytes(*shndx as usize)?;
                    let write_frags = |frags: &[bald_layout_types::MergeFrag]| {
                        for f in frags {
                            if !f.owned {
                                continue;
                            }
                            let dst = (osec.offset + f.out_off as u64) as usize;
                            // SAFETY: fragment ranges are disjoint (one owner each)
                            // and lie inside the output section.
                            let dst = unsafe {
                                std::slice::from_raw_parts_mut(
                                    (out_base + dst) as *mut u8,
                                    f.len as usize,
                                )
                            };
                            copy_bytes(dst, &data[f.in_off as usize..(f.in_off + f.len) as usize]);
                        }
                    };
                    // A few Rust debug-string inputs contain a material fraction
                    // of all unique fragments. Split those tables so an idle
                    // worker can steal their tail.
                    const MERGE_CHUNK_FRAGS: usize = 512;
                    if split && fm.fragments().len() > MERGE_CHUNK_FRAGS * 2 {
                        fm.fragments()
                            .par_chunks(MERGE_CHUNK_FRAGS)
                            .for_each(write_frags);
                    } else {
                        write_frags(fm.fragments());
                    }
                    Ok(())
                };
                // Small links do not retain a write plan; parallel fan-out only
                // pays once the fragment population is substantial.
                const MERGE_PAR_MIN_FRAGS: usize = 2048;
                let frags: usize = merge_inputs
                    .iter()
                    .map(|(_, fm)| fm.fragments().len())
                    .sum();
                if dbg {
                    eprintln!(
                        "  merge_inputs: {} entries (of {}), {} frags",
                        merge_inputs.len(),
                        layout.merge.len(),
                        frags
                    );
                }
                if frags < MERGE_PAR_MIN_FRAGS {
                    merge_inputs
                        .iter()
                        .try_for_each(|input| write_merge(input, false))?;
                } else {
                    merge_inputs
                        .par_iter()
                        .try_for_each(|input| write_merge(input, true))?;
                }
            }

            if dbg {
                eprintln!(
                    "write.content.merge: {:.3} ms",
                    ct0.elapsed().as_secs_f64() * 1e3
                );
            }
            // --- Compressed .debug_* sections: their SHF_COMPRESSED blob (Chdr +
            // zlib stream) was assembled before the write; drop it in verbatim. The
            // section carries no copy jobs, so this is the only writer of its bytes.
            for (idx, blob) in debug_blobs {
                let off = layout.outsecs[*idx as usize].offset as usize;
                copy_bytes(&mut out[off..off + blob.len()], blob);
            }

            if dbg {
                eprintln!(
                    "write.content.blobs: {:.3} ms",
                    ct0.elapsed().as_secs_f64() * 1e3
                );
            }
            // --- IFUNC machinery: .iplt stubs (jmp through .igot) and .igot initial
            // contents. The IRELATIVE records go in .rela.iplt for a static link
            // (crt processes them) or .rela.dyn for a dynamic/PIE link (ld.so does);
            // the latter is emitted in write_dynamic.
            if let (Some(iplt_sec), Some(igot_sec)) = (layout.iplt_sec, layout.igot_sec) {
                let iplt = &layout.outsecs[iplt_sec as usize];
                let igot = &layout.outsecs[igot_sec as usize];
                for (i, &resolver) in layout.iplt_resolvers.iter().enumerate() {
                    let stub_addr = iplt.addr + i as u64 * 16;
                    // One slot per resolver, at the target's word size.
                    let word = layout.arch.word_size();
                    let slot_addr = igot.addr + i as u64 * word;
                    let stub = (iplt.offset + i as u64 * 16) as usize;
                    if layout.arch == Arch::Riscv64 {
                        // auipc t3, %pcrel_hi(slot); ld t3, %pcrel_lo(slot)(t3);
                        // jalr t1, t3; nop — the same stub as a lazy PLT entry, but
                        // loading the resolver-filled .igot slot.
                        let v = slot_addr as i64 - stub_addr as i64;
                        write32(
                            out,
                            stub,
                            0x0000_0e17 | (((v + 0x800) >> 12) as u32 & 0xf_ffff) << 12,
                        );
                        write32(out, stub + 4, 0x000e_3e03 | ((v as u32 & 0xfff) << 20));
                        write32(out, stub + 8, 0x000e_0367); // jalr t1, t3
                        write32(out, stub + 12, 0x0000_0013); // nop
                    } else if layout.arch == Arch::Aarch64 {
                        // adrp x16, page(slot); ldr x17, [x16, #:lo12:slot];
                        // add x16, x16, #:lo12:slot; br x17.
                        let page =
                            ((slot_addr as i64 & !0xfff) - (stub_addr as i64 & !0xfff)) >> 12;
                        let immlo = (page as u32) & 0x3;
                        let immhi = ((page as u32) >> 2) & 0x7_ffff;
                        write32(out, stub, 0x9000_0010 | (immlo << 29) | (immhi << 5)); // adrp x16
                        write32(
                            out,
                            stub + 4,
                            0xf940_0211 | ((((slot_addr & 0xfff) >> 3) as u32) << 10),
                        ); // ldr x17,[x16,#lo12]
                        write32(
                            out,
                            stub + 8,
                            0x9100_0210 | (((slot_addr & 0xfff) as u32) << 10),
                        ); // add x16,x16,#lo12
                        write32(out, stub + 12, 0xd61f_0220); // br x17
                    } else if layout.arch == Arch::X86 {
                        // i386 has no PC-relative addressing: the stub names
                        // its slot outright in an absolute image, and reaches
                        // it through the GOT base in %ebx in a PIC one — the
                        // same two forms the PLT has.
                        out[stub] = 0xff;
                        if layout.pie || layout.shared {
                            out[stub + 1] = 0xa3; // jmp *disp(%ebx)
                            write32(out, stub + 2, (slot_addr - layout.got_base) as u32);
                        } else {
                            out[stub + 1] = 0x25; // jmp *slot
                            write32(out, stub + 2, slot_addr as u32);
                        }
                        out[stub + 6..stub + 16].fill(0x90);
                    } else {
                        // ff 25 rel32: jmp *slot(%rip), then nop padding to 16 bytes.
                        out[stub] = 0xff;
                        out[stub + 1] = 0x25;
                        write32(
                            out,
                            stub + 2,
                            (slot_addr as i64 - (stub_addr as i64 + 6)) as u32,
                        );
                        out[stub + 6..stub + 16].fill(0x90);
                    }
                    // Slot starts as the resolver address — harmless before
                    // startup processing, and on i386 it is also where the
                    // REL record's addend has to live, since REL has no
                    // addend field of its own.
                    let slot_off = (igot.offset + i as u64 * word) as usize;
                    out[slot_off..slot_off + word as usize]
                        .copy_from_slice(&resolver.to_le_bytes()[..word as usize]);
                    if let Some(rela_sec) = layout.rela_iplt_sec {
                        let rela = &layout.outsecs[rela_sec as usize];
                        let r = Rela {
                            r_offset: slot_addr,
                            r_info: layout.arch.r_irelative() as u64,
                            r_addend: resolver as i64,
                        };
                        if layout.arch.is_32bit() {
                            // REL: the resolver address is already in the
                            // slot above, which is where the startup code
                            // reads it from.
                            let rel = Rel32::from(&r);
                            let off = (rela.offset + i as u64 * REL32_SIZE) as usize;
                            out[off..off + 8].copy_from_slice(bytemuck::bytes_of(&rel));
                        } else {
                            let off = (rela.offset + i as u64 * 24) as usize;
                            out[off..off + 24].copy_from_slice(bytemuck::bytes_of(&r));
                        }
                    }
                }
            }

            if dbg {
                eprintln!(
                    "write.content.iplt: {:.3} ms",
                    ct0.elapsed().as_secs_f64() * 1e3
                );
            }
            // --- aarch64 range-extension veneers: adrp x16, target; add x16, x16,
            // #:lo12:target; br x16. Reached from an out-of-range CALL26/JUMP26 that
            // the applier redirected here; the stub bridges the remaining distance
            // (up to ±4 GB). The file offset of each veneer address is found through
            // its (executable) output section.
            for &(addr, target) in &layout.veneers {
                let Some(sec) = layout
                    .outsecs
                    .iter()
                    .find(|s| addr >= s.addr && addr < s.addr + s.size)
                else {
                    continue;
                };
                let o = (sec.offset + (addr - sec.addr)) as usize;
                let page = ((target as i64 & !0xfff) - (addr as i64 & !0xfff)) >> 12;
                let immlo = (page as u32) & 0x3;
                let immhi = ((page as u32) >> 2) & 0x7_ffff;
                write32(out, o, 0x9000_0010 | (immlo << 29) | (immhi << 5)); // adrp x16
                write32(out, o + 4, 0x9100_0210 | (((target & 0xfff) as u32) << 10)); // add x16,x16,#lo12
                write32(out, o + 8, 0xd61f_0200); // br x16
                write32(out, o + 12, 0xd503_201f); // nop (pad to 16)
            }

            if dbg {
                eprintln!(
                    "write.content.got+merge+iplt: {:.3} ms",
                    ct0.elapsed().as_secs_f64() * 1e3
                );
            }

            // --- Merged .note.gnu.property contents.
            if let Some(gp) = layout.gnu_property_sec {
                let o = layout.outsecs[gp as usize].offset as usize;
                write32(out, o, 4); // namesz "GNU\0"
                write32(out, o + 4, layout.gnu_properties.len() as u32 * 16); // descsz
                write32(out, o + 8, NT_GNU_PROPERTY_TYPE_0);
                out[o + 12..o + 16].copy_from_slice(b"GNU\0");
                for (i, &(pr_type, value)) in layout.gnu_properties.iter().enumerate() {
                    let p = o + 16 + i * 16;
                    write32(out, p, pr_type);
                    write32(out, p + 4, 4); // pr_datasz
                    write32(out, p + 8, value); // + 4 bytes of pad to 8
                }
            }
            if let (Some(sec), Some(attributes)) =
                (layout.riscv_attributes_sec, &layout.riscv_attributes)
            {
                let offset = layout.outsecs[sec as usize].offset as usize;
                out[offset..offset + attributes.len()].copy_from_slice(attributes);
            }

            // --- Package metadata note: "FDO" plus the distribution's JSON,
            // NUL-terminated, which is the whole of what the note is.
            if let Some(pn) = layout.package_note_sec
                && let Some(json) = &layout.package_metadata
            {
                let o = layout.outsecs[pn as usize].offset as usize;
                write32(out, o, 4); // namesz "FDO\0"
                // ld rounds the descriptor size up to the note's 4-byte padding
                // rather than reporting the string's own length; readers take
                // either, and matching ld keeps a byte comparison meaningful.
                write32(out, o + 4, align_up(json.len() as u64 + 1, 4) as u32);
                write32(out, o + 8, NT_FDO_PACKAGING_METADATA);
                out[o + 12..o + 16].copy_from_slice(b"FDO\0");
                out[o + 16..o + 16 + json.len()].copy_from_slice(json.as_bytes());
            }

            // --- Android memory-tagging note: "Android\0" and four bytes
            // saying which mode the loader should run this program in.
            if let Some(mt) = layout.memtag_note_sec {
                let o = layout.outsecs[mt as usize].offset as usize;
                write32(out, o, 8); // namesz "Android\0"
                write32(out, o + 4, 4); // descsz
                write32(out, o + 8, NT_ANDROID_TYPE_MEMTAG);
                out[o + 12..o + 20].copy_from_slice(b"Android\0");
                write32(out, o + 20, layout.memtag_bits);
            }

            // --- Build-ID note header (descriptor filled after the file is complete).
            if let Some(bi) = layout.build_id_sec {
                let o = layout.outsecs[bi as usize].offset as usize;
                let len = layout.build_id.as_ref().map_or(0, |b| b.len());
                write32(out, o, 4); // namesz "GNU\0"
                write32(out, o + 4, len as u32); // descsz
                write32(out, o + 8, NT_GNU_BUILD_ID); // type
                out[o + 12..o + 16].copy_from_slice(b"GNU\0");
            }
            Ok(())
        },
    );
    r?;
    if let Some(error) = copy_err.into_inner().unwrap() {
        return Err(error);
    }
    Ok(())
}
