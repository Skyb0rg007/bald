//! Output file writing: fused parallel copy + relocate.
//!
//! The output file is mmapped at its final size, then split into disjoint
//! `&mut [u8]` slices — one per input section — which rayon fills in
//! parallel. Relocations are applied while the copied bytes are still hot in
//! cache (mold's design doc calls this "effectively zero-cost", and both mold
//! and wild do it this way).

use anyhow::{Context, Result, bail};
use memmap2::MmapMut;
use rayon::prelude::*;
use std::fs::OpenOptions;
#[cfg(unix)]
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::Path;

use bald_elf::*;
use bald_input::FileRef;
use bald_layout_types::{
    DROPPED, EH_FRAME_SEC, EHDR_SIZE, FragMap, GotTarget, Layout, MERGE_SEC,
    ehdr_size, phdr_size, shdr_size, sym_size,
};
use bald_output_apply::{Job, apply_relocations, write_eh_frame, write32};
use bald_output_dyn::write_dynamic;
use bald_resolve::Resolution;

pub mod debug_split;
pub mod gdb_index;

/// Whether this OS can pre-fault a shared mapping for writing at all.
///
/// Linux does it with `MADV_POPULATE_WRITE`. Darwin has no equivalent —
/// `MADV_WILLNEED` pages in for *reading* and leaves the write faults in
/// place, so it would buy the populate crew nothing — and with no work to
/// do, the crew is not started there rather than spun on a no-op.
const POPULATE_AVAILABLE: bool = cfg!(target_os = "linux");

/// Fresh, preallocated outputs above this size use the streaming write route
/// regardless of their retained merge shape.
const STREAM_WRITE_MIN_BYTES: u64 = 256 << 20;
const MID_STREAM_WRITE_MIN_BYTES: u64 = 128 << 20;
const MID_STREAM_MERGE_MIN_BYTES: u64 = 60 << 20;
const MERGE_OVERLAP_MIN_BYTES: u64 = 40 << 20;
pub const GIANT_WRITE_MIN_BYTES: u64 = 1 << 30;

#[inline]
fn retained_merge_output_bytes(layout: &Layout) -> u64 {
    layout.merge_writes.iter().fold(0u64, |bytes, group| {
        let Some((first, last)) = group.writes.first().zip(group.writes.last()) else {
            return bytes;
        };
        let span = last
            .out_off
            .saturating_add(last.len)
            .saturating_sub(first.out_off) as u64;
        bytes.saturating_add(span)
    })
}

#[inline]
fn streaming_write_shape(file_data_bytes: u64, merge_bytes: u64) -> bool {
    file_data_bytes >= STREAM_WRITE_MIN_BYTES
        || (file_data_bytes >= MID_STREAM_WRITE_MIN_BYTES
            && merge_bytes >= MID_STREAM_MERGE_MIN_BYTES)
}

/// Whether the finished layout has enough output-ordered copy and merge work
/// to repay a dedicated streaming write pool.
pub fn streaming_write_route(layout: &Layout, prepared_output: bool) -> bool {
    cfg!(target_os = "linux")
        && prepared_output
        && streaming_write_shape(layout.file_data_end, retained_merge_output_bytes(layout))
}

/// Fault a range in for writing, ahead of the writers that will touch it.
/// Advisory: on failure the writers simply fault as they go.
#[inline]
fn populate_write(_addr: *mut libc::c_void, _len: usize) {
    #[cfg(target_os = "linux")]
    unsafe {
        libc::madvise(_addr, _len, libc::MADV_POPULATE_WRITE);
    }
}

/// Rewrite the finished ELF as the raw loadable image: every allocated
/// section with contents, at its LOAD address, from the lowest to the
/// highest — the bytes a flash programmer takes, and what `objcopy -O
/// binary` extracts from the ELF. NOBITS sections leave holes of zero, as
/// they do in memory.
pub fn write_binary_image(path: &Path, layout: &Layout) -> Result<()> {
    let mut parts: Vec<(u64, u64, u64)> = layout
        .outsecs
        .iter()
        .filter(|o| o.flags & SHF_ALLOC != 0 && !o.is_nobits() && o.size > 0)
        .map(|o| (o.lma, o.offset, o.size))
        .collect();
    if parts.is_empty() {
        std::fs::write(path, [])?;
        return Ok(());
    }
    parts.sort_unstable();
    let (base, image_len) = binary_image_span(&parts)?;
    let elf = std::fs::read(path).with_context(|| format!("re-reading {}", path.display()))?;
    let mut image = Vec::new();
    image
        .try_reserve_exact(image_len)
        .context("cannot allocate raw binary image")?;
    image.resize(image_len, 0);
    for (lma, offset, size) in parts {
        let from = usize::try_from(offset).context("raw image source offset exceeds address space")?;
        let to = usize::try_from(
            offset
                .checked_add(size)
                .context("raw image source range overflows")?,
        )
        .context("raw image source end exceeds address space")?;
        let at = usize::try_from(lma - base).context("raw image LMA exceeds address space")?;
        let image_end = at
            .checked_add(usize::try_from(size).context("raw image section is too large")?)
            .context("raw image destination range overflows")?;
        let source = elf
            .get(from..to)
            .context("raw image section extends past the ELF file")?;
        let destination = image
            .get_mut(at..image_end)
            .context("raw image section extends past the image")?;
        destination.copy_from_slice(source);
    }
    std::fs::write(path, &image).with_context(|| format!("writing {}", path.display()))?;
    Ok(())
}

/// Overall LMA span of a sorted, non-empty raw-image section list.
fn binary_image_span(parts: &[(u64, u64, u64)]) -> Result<(u64, usize)> {
    let base = parts[0].0;
    let end = parts.iter().try_fold(base, |end, &(lma, _, size)| {
        Ok::<_, anyhow::Error>(end.max(
            lma.checked_add(size)
                .context("raw image LMA range overflows")?,
        ))
    })?;
    let len = usize::try_from(end - base).context("raw binary image exceeds address space")?;
    Ok((base, len))
}

/// Inputs for materializing a completed ELF layout.
pub struct WriteRequest<'a> {
    pub path: &'a Path,
    pub files: &'a [FileRef],
    pub resolution: &'a Resolution,
    pub layout: &'a Layout,
    pub strip_all: bool,
    pub dynamic_linker: &'a str,
    /// Pre-compressed `.debug_*` section blobs (Chdr + zlib stream), keyed by
    /// output-section index. Empty unless --compress-debug-sections=zlib. The
    /// matching sections carry SHF_COMPRESSED in `layout` (sized to the blob),
    /// and `build_jobs` skips them, so nothing else writes those bytes.
    pub debug_blobs: &'a [(u32, Vec<u8>)],
    pub prepared_output: Option<LayoutPrepopulate>,
}

pub fn write(request: WriteRequest<'_>) -> Result<()> {
    let WriteRequest {
        path,
        files,
        resolution,
        layout,
        strip_all: strip,
        dynamic_linker: interp_path,
        debug_blobs,
        prepared_output,
    } = request;
    let dbg = std::env::var_os("BALD_WRITE_STATS").is_some();
    let retained_merge_bytes = retained_merge_output_bytes(layout);
    let streaming_write = cfg!(target_os = "linux")
        && prepared_output.is_some()
        && streaming_write_shape(layout.file_data_end, retained_merge_bytes);
    let giant_write = streaming_write && layout.file_data_end >= GIANT_WRITE_MIN_BYTES;
    // Moderate outputs need enough pieces to expose skew between output
    // sections. Giant links already produce hundreds of pieces at 8 MiB;
    // making them smaller only adds scheduling and page-cache contention.
    let ordered_chunk_bytes =
        streaming_write.then_some(if giant_write { 8 << 20 } else { 4 << 20 });
    if dbg {
        eprintln!(
            "write.route: streaming={streaming_write} giant={giant_write} file_data={} prepared={}",
            layout.file_data_end,
            prepared_output.is_some()
        );
    }
    let mut t0 = std::time::Instant::now();
    let mut mark = |what: &str| {
        if dbg {
            let now = std::time::Instant::now();
            eprintln!("write.{what}: {:.3} ms", (now - t0).as_secs_f64() * 1e3);
            t0 = now;
        }
    };
    // Section header table: null + output sections + .symtab/.strtab/.shstrtab.
    let mut shstrtab: Vec<u8> = vec![0];
    let mut name_offsets = Vec::with_capacity(layout.outsecs.len());
    for &i in &layout.order {
        let osec = &layout.outsecs[i as usize];
        name_offsets.push(shstrtab.len() as u32);
        shstrtab.extend_from_slice(osec.name);
        shstrtab.push(0);
    }
    let symtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".symtab\0");
    let strtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".strtab\0");
    let shstrtab_name = shstrtab.len() as u32;
    shstrtab.extend_from_slice(b".shstrtab\0");

    let bald_layout_types::SymtabPlan {
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
    } = &layout.symtab;

    // Independent startup jobs share one join: the small name-byte reduction
    // over layout's already-gathered symbols and output-file open/rename-aside.
    // A reused inode also builds its ordered copy jobs here (gap restoration
    // needs them before mmap writers); a fresh inode defers the scan into
    // copy+relocate below.
    // Only set_len/mmap need the symbol sizes, so they wait below.
    let (
        (n_locals, local_meta, gchunk, global_meta),
        (file_res, prepared_map, jobs, spans, job_gaps, upfront),
    ) = rayon::join(
        || {
            let t = std::time::Instant::now();
            let n_locals: usize = local_chunks.iter().map(|c| c.len()).sum();
            let local_meta: Vec<usize> = local_chunks
                .par_iter()
                .map(|c| c.iter().map(|(_, n)| n.len() + 1).sum())
                .collect();
            // Two chunks per worker hide name-length and page-fault skew on
            // export-heavy DSOs; ordinary links retain the 16-way floor and
            // the 1K-symbol minimum keeps task overhead bounded.
            let gchunks = (rayon::current_num_threads() * 2).clamp(16, 64);
            let gchunk = (global_syms.len() / gchunks).max(1024);
            let global_meta: Vec<usize> = global_syms
                .par_chunks(gchunk)
                .map(|c| c.iter().map(|(_, n)| n.len() + 1).sum())
                .collect();
            if dbg {
                eprintln!(
                    "write.symtab_sizes: {:.3} ms",
                    t.elapsed().as_secs_f64() * 1e3
                );
            }
            (n_locals, local_meta, gchunk, global_meta)
        },
        move || {
            let t = std::time::Instant::now();
            let (file_res, prepared_map) = match prepared_output {
                Some(prepared) => match prepared.finish() {
                    Ok((file, map)) => (Ok((file, false)), Some(map)),
                    Err(error) => (Err(error), None),
                },
                None => (open_output(path), None),
            };
            if dbg {
                eprintln!("write.open: {:.3} ms", t.elapsed().as_secs_f64() * 1e3);
            }
            let reused_hint = matches!(&file_res, Ok((_, true)));
            // A reused inode needs ordered jobs now to restore every gap in
            // its old contents. A fresh inode is already zeroed: defer its
            // dense section walk to copy+relocate, where it can overlap the
            // dynamic/eh writers instead of gating mmap and every writer.
            let (mut jobs, spans) = if reused_hint || ordered_chunk_bytes.is_some() {
                build_jobs(files, layout, true, streaming_write && !giant_write)
            } else {
                (Vec::new(), Vec::new())
            };
            let mut job_gaps: Vec<(u32, u32)> = Vec::with_capacity(jobs.len());
            for &(i, start, len) in &spans {
                let b = &mut jobs[start as usize..(start + len) as usize];
                if b.windows(2).any(|w| w[0].out_off > w[1].out_off) {
                    b.sort_unstable_by_key(|j| j.out_off);
                }
                if reused_hint {
                    // Reused inode: every byte of the previous output must be
                    // either overwritten or re-zeroed. Padding INSIDE a
                    // job-bearing output section is assigned to its copy jobs
                    // (each zeroes its leading gap; the section's last job
                    // takes the tail up to the section end) — zeroed inline,
                    // cache-hot, instead of a whole-content sweep that
                    // rewrote 30MB to refresh 2. Everything outside
                    // job-bearing sections (synthetic sections, merge-only
                    // sections, inter-section padding) is zeroed up front —
                    // it must be zero BEFORE the concurrent dynamic/eh
                    // writers run.
                    let osec = &layout.outsecs[i as usize];
                    let mut prev_end = osec.offset;
                    for j in b.iter() {
                        job_gaps.push(((j.out_off - prev_end) as u32, 0));
                        prev_end = j.out_off + j.size;
                    }
                    if let Some(last) = job_gaps.last_mut() {
                        last.1 = (osec.offset + osec.size - prev_end) as u32;
                    }
                }
            }
            // Up-front zero list: the content region minus job-bearing
            // output-section spans, coalesced (a few dozen ranges).
            let mut upfront: Vec<(u64, u64)> = Vec::new();
            if reused_hint {
                let mut cursor = 0u64;
                for &(i, _, _) in &spans {
                    let osec = &layout.outsecs[i as usize];
                    if osec.offset > cursor {
                        upfront.push((cursor, osec.offset));
                    }
                    cursor = cursor.max(osec.offset + osec.size);
                }
                if layout.file_data_end > cursor {
                    upfront.push((cursor, layout.file_data_end));
                }
            }
            if dbg {
                eprintln!("write.open+jobs: {:.3} ms", t.elapsed().as_secs_f64() * 1e3);
            }
            (file_res, prepared_map, jobs, spans, job_gaps, upfront)
        },
    );
    let (file, reused) = file_res?;
    mark("symtab-sizes+open+jobs");
    // Sizes are known from the layout-gathered symbols; the tables themselves
    // are assembled directly into the output mapping below, sparing an
    // intermediate copy of half a megabyte on a large link.
    // Per-chunk (symbol count, name bytes incl. NUL) totals, computed in
    // parallel: they yield the table sizes here AND the per-chunk scatter
    // bases that let the tail assembly below run in parallel — the serial
    // per-symbol append was ~14 ms of one worker on a 111k-symbol link.
    let (symtab_size, strtab_size, first_global) = if strip {
        (0u64, 0u64, 0u32)
    } else {
        let names: usize = local_meta.iter().sum::<usize>() + global_meta.iter().sum::<usize>();
        (
            (1 + n_locals as u64 + global_syms.len() as u64) * sym_size(layout.arch),
            (1 + names) as u64,
            (1 + n_locals) as u32,
        )
    };

    let symtab_off = align_up(layout.file_data_end, 8);
    // Patch support (--incremental): record where each input symbol's
    // output symtab entry lives, so a size-drift patch can repair st_size
    // in place. Only standalone objects with cache records keep theirs.
    if bald_input::cache::incremental_recording() && !strip {
        bald_input::cache::record_symtab_base(symtab_off, layout.dynamic.is_some());
        let mut per_file: Vec<Vec<(u32, u32)>> = vec![Vec::new(); files.len()];
        let mut entry = 1u32;
        for (fi, idxs) in local_idxs.iter().enumerate() {
            for (k, &in_idx) in idxs.iter().enumerate() {
                per_file[fi].push((in_idx, entry + k as u32));
            }
            entry += local_chunks[fi].len() as u32;
        }
        for (k, origin) in global_origins.iter().enumerate() {
            if let Some((f, sym)) = origin {
                per_file[*f as usize].push((*sym, entry + k as u32));
            }
        }
        for (fi, slots) in per_file.into_iter().enumerate() {
            if !slots.is_empty() {
                bald_input::cache::record_symtab_slots(files[fi].name, slots);
            }
        }
    }
    let strtab_off = symtab_off + symtab_size;
    let shstrtab_off = strtab_off + strtab_size;
    // -z nosectionheader asked for an image with nothing after its last
    // section: no header table, and (since nothing could name them without
    // one) no `.shstrtab` either. `strip` is implied with it, so the symbol
    // tables are already gone and the file ends where the data does.
    let no_shdrs = layout.no_section_headers;
    let (shoff, shnum) = if no_shdrs {
        (0, 0)
    } else {
        (
            align_up(shstrtab_off + shstrtab.len() as u64, 8),
            layout.order.len() as u64 + 4,
        )
    };
    let total_size = if no_shdrs {
        symtab_off
    } else {
        shoff + shnum * shdr_size(layout.arch)
    };

    file.set_len(total_size)?;
    mark("set_len");
    // An early-prepopulated mapping was fallocated at its estimated length
    // before any faulting began. Truncating that file to its exact (smaller)
    // layout preserves every extent below the new EOF, so repeating fallocate
    // here would only reacquire the filesystem's allocation locks.
    let prepared_covers_output = prepared_map
        .as_ref()
        .is_some_and(|map| map.len() >= total_size as usize);
    // Late extent reservation pays only once outputs are genuinely large.
    // The original 64-MiB gate admitted 81-107 MiB outputs whose synchronous
    // fallocate cost dominated the faults it avoided (9-32% slower end to
    // end across three independent many-object links). The measured winners
    // start at 146 MiB, so keep a little margin below them without charging
    // the moderate-output class.
    #[cfg(target_os = "linux")]
    const LATE_FALLOCATE_MIN_BYTES: u64 = 128 << 20;
    #[cfg(target_os = "linux")]
    if !reused
        && !prepared_covers_output
        && total_size >= LATE_FALLOCATE_MIN_BYTES
        && !std::env::var_os("BALD_FALLOCATE").is_some_and(|v| v == "0")
    {
        let t = std::time::Instant::now();
        // Hundreds-of-MiB debug executables otherwise make every parallel
        // mmap writer allocate extents through the page-fault path. On ext4
        // those faults serialize on delayed-allocation locks (Mise spent over
        // half its sampled cycles spinning there). Reserving the extent once
        // costs about 1 ms and cuts 15-30 ms from 146-778 MB cold outputs.
        // Moderate 81-107 MiB outputs are also slower with fallocate, hence
        // the conservative size gate. A reused inode already has its extents.
        // Advisory: unsupported filesystems simply keep the old fault path.
        let result = unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, total_size as libc::off_t) };
        if dbg {
            eprintln!(
                "write.fallocate: {:.3} ms rc={result}",
                t.elapsed().as_secs_f64() * 1e3
            );
        }
    }
    let mut map = match prepared_map {
        Some(map) if prepared_covers_output => map,
        Some(map) => {
            drop(map);
            unsafe { MmapMut::map_mut(&file) }
                .with_context(|| format!("cannot mmap output file {}", path.display()))?
        }
        None => unsafe { MmapMut::map_mut(&file) }
            .with_context(|| format!("cannot mmap output file {}", path.display()))?,
    };
    #[cfg(target_os = "linux")]
    if streaming_write {
        unsafe {
            libc::madvise(
                map.as_mut_ptr().cast::<libc::c_void>(),
                map.len(),
                libc::MADV_HUGEPAGE,
            );
        }
    }
    #[cfg(target_os = "linux")]
    if streaming_write {
        unsafe {
            libc::madvise(
                map.as_mut_ptr().cast::<libc::c_void>(),
                map.len(),
                libc::MADV_RANDOM,
            );
        }
    }
    mark("mmap");
    // Write faults on a shared file mapping get no fault-around: one trap
    // per 4 KB page, ~12k of them on a 50 MB output, paid inside the parallel
    // copy (and, worse, inside the single-threaded metadata tail) under
    // mmap_lock. A dedicated prefetch thread walks the mapping with chunked
    // MADV_POPULATE_WRITE, soaking up idle CPU to fault pages in before the
    // writers reach them. Populating eagerly on the rayon pool instead was
    // measured SLOWER overall (16-40 ms wall — the per-inode page-cache and
    // delalloc locks serialize it), so it must only ever run concurrently
    // with real work. The tail region is populated first: the symtab/strtab
    // assembly is serial, so it hurts the most per fault.
    // Two ways of going wider here were built, measured and rejected on a
    // 32-thread host, both for the same reason — the kernel serializes the
    // fault path (page allocation and the per-inode page-cache locks), so
    // adding threads on our side buys nothing:
    //   * populating the whole map on the rayon pool BEFORE the copy:
    //     36.5 ms vs 33.6 ms on the mold self-link;
    //   * a 3-thread populate crew sharing a cursor alongside the copy:
    //     inside noise (paired ratio 1.018 on W6, 0.969 on W8).
    // The measured floor says the same thing: a bare 50 MB parallel memcpy
    // into a fresh shared mapping is 4.60 ms at 16 threads against 2.70 ms
    // over pages already faulted, and no arrangement of populate threads
    // recovers that 1.9 ms.
    let pop_stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let pop_enabled = POPULATE_AVAILABLE
        && !streaming_write
        && !std::env::var_os("BALD_POPULATE").is_some_and(|v| v == "0");
    let pop_handle = if !pop_enabled {
        None
    } else {
        let base = map.as_mut_ptr() as usize;
        let len = total_size as usize;
        let content_len = symtab_off as usize;
        let stop = pop_stop.clone();
        Some(std::thread::spawn(move || {
            const POP_CHUNK: usize = 2 << 20;
            let run = |from: usize, to: usize| {
                let mut off = from;
                while off < to {
                    if stop.load(std::sync::atomic::Ordering::Relaxed) {
                        return false;
                    }
                    let clen = POP_CHUNK.min(to - off);
                    // Advisory: on failure (old kernel) writers fault as
                    // before.
                    populate_write((base + off) as *mut _, clen);
                    off += clen;
                }
                true
            };
            let page_floor = content_len & !4095;
            if run(page_floor, len) {
                run(0, page_floor);
            }
        }))
    };
    // Reused inode: the mapping shows the PREVIOUS output's bytes, not
    // fresh zero pages. Every byte a copy job covers is overwritten below;
    // restore the zero contract for everything else — inter-job padding,
    // synthetic sections whose writers leave loader-filled slots zero, the
    // metadata tail's NUL terminators and null entries — by zeroing the
    // complement of the job spans, in parallel (jobs are ascending and
    // disjoint; the content_side loop re-validates that before writing).
    // Reused inode: zero everything OUTSIDE job-bearing output sections
    // now — synthetic sections (whose concurrent writers rely on zeroed
    // slack), merge-only sections, inter-section padding, ehdr/phdr slack.
    // A few dozen coalesced ranges; the padding INSIDE job-bearing sections
    // is zeroed inline by each copy job below (cache-hot, ~2MB total),
    // which replaces the earlier whole-content sweep that rewrote 30MB to
    // refresh 2. The metadata tail's writers cover every one of its bytes.
    if reused {
        const ZCHUNK: u64 = 2 << 20;
        let mut pieces: Vec<(u64, u64)> = Vec::new();
        for &(a, b) in &upfront {
            let mut a = a;
            while a < b {
                let e = (a + ZCHUNK).min(b);
                pieces.push((a, e));
                a = e;
            }
        }
        let base = map.as_mut_ptr() as usize;
        pieces.par_iter().for_each(|&(a, b)| unsafe {
            std::ptr::write_bytes((base + a as usize) as *mut u8, 0, (b - a) as usize);
        });
    }
    let out: &mut [u8] = &mut map[..total_size as usize];
    mark("open+mmap");

    // Everything at or past `symtab_off` (symtab, strtab, shstrtab, section
    // headers) is metadata whose content depends only on layout — none of it
    // reads section bytes. Split the buffer there so the metadata half can be
    // assembled CONCURRENTLY with copy+relocate below: the write phase's
    // serial tail measured ~1-2 ms of one-core work while three cores idled.
    let (content, tail) = out.split_at_mut(symtab_off as usize);

    // Wide hash builds can digest every globally aligned chunk wholly inside
    // the metadata tail once that arm has finished. The one chunk straddling
    // `symtab_off` stays for the final pass, after both writers have joined.
    let boundary_chunk = symtab_off as usize / DIGEST_CHUNK;
    let hash_id = boundary_chunk > 1
        && layout.build_id_sec.is_some()
        && matches!(&layout.build_id, Some(bald_args::BuildId::Hash(_)))
        && rayon::current_num_threads() >= 8;
    let tail_chunk = (symtab_off as usize).div_ceil(DIGEST_CHUNK);
    let early_digest_discard = hash_id && streaming_write;
    let early_partials: Vec<std::sync::Mutex<Option<DigestPartial>>> = if early_digest_discard {
        (0..boundary_chunk)
            .map(|_| std::sync::Mutex::new(None))
            .collect()
    } else {
        Vec::new()
    };

    // --- Parallel copy + relocate. An infallible `for_each` with an
    // error slot instead of `try_for_each`: the fallible fold threads a
    // `Result` through rayon's per-item plumbing, and errors here mean
    // malformed input — the slot is only ever touched on that cold path.
    let copy_err = std::sync::Mutex::new(None);
    // The dynamic-linking sections (.interp/.dynstr/.dynsym/.hash/.plt/
    // .got.plt/.rela.*/.gnu.version*/.dynamic) are all synthetic — no copy
    // job ever targets them — and the rebuilt .eh_frame/.eh_frame_hdr are
    // excluded from jobs (EH_FRAME_SEC). Both writers only read their own
    // output regions, so they can run CONCURRENTLY with the parallel copy:
    // serialized after it they added ~4-5 ms of one-core tail on a large
    // link. The raw-pointer view hands each arm of the join its own full
    // slice; disjointness of the touched ranges is what makes this sound.
    struct ContentView(*mut u8, usize);
    unsafe impl Sync for ContentView {}
    impl ContentView {
        fn raw_parts(&self) -> (*mut u8, usize) {
            (self.0, self.1)
        }
    }
    let content_view = ContentView(content.as_mut_ptr(), content.len());
    let dyn_eh_side = || -> Result<()> {
        let (ptr, len) = content_view.raw_parts();
        // SAFETY: this arm writes only synthetic dynamic and EH sections.
        let out = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        write_dynamic(out, files, resolution, layout, interp_path)?;
        write_eh_frame(out, files, layout)
    };
    // Padding inside executable output sections is filled with no-ops, not
    // left zero: a reader that decodes the section — objtool, on the
    // kernel's `vmlinux.o` — desynchronises on a run of zeroes that is not a
    // multiple of the instruction they decode to, and then cannot find the
    // function after it. Computed and written here, beside the copy jobs
    // rather than after them: the ranges are the gaps BETWEEN contributions,
    // so nothing else writes them, and the pages are the ones the copies are
    // touching anyway.
    let code_fill_side = |out: &mut [u8]| {
        let exec: Vec<bool> = layout
            .outsecs
            .iter()
            .map(|o| o.flags & SHF_EXECINSTR != 0 && !o.is_nobits() && o.size > 0)
            .collect();
        if !exec.iter().any(|&e| e) {
            return;
        }
        let size_of = |fi: usize, shndx: usize| {
            files[fi].section_geometry(shndx).0 - layout.deletions.total(fi as u32, shndx as u32)
        };
        // Reading each contribution's size touches its section header again,
        // which is the expensive half; the files are walked in parallel and
        // only the cursor over what they found is serial.
        let per_file: Vec<Vec<(u32, u64, u64)>> = layout
            .placements
            .par_iter()
            .enumerate()
            .map(|(fi, file)| {
                let mut found = Vec::new();
                for (shndx, p) in file.iter().enumerate() {
                    if p.out_sec >= MERGE_SEC || !exec[p.out_sec as usize] {
                        continue;
                    }
                    let size = size_of(fi, shndx);
                    if size > 0 {
                        found.push((p.out_sec, p.offset, size));
                    }
                }
                found
            })
            .collect();
        let mut cursor = vec![0u64; layout.outsecs.len()];
        // A section whose contributions did NOT come out in ascending order
        // — `--symbol-ordering-file`, `--reverse-sections`, the constructor
        // sort — cannot be read with a cursor, and reading it wrong would
        // fill over real code. Those few are collected and sorted below.
        let mut jumbled = vec![false; layout.outsecs.len()];
        let mut fills: Vec<(u32, u64, u64)> = Vec::new();
        for (sec, offset, size) in per_file.iter().flatten().copied() {
            let at = &mut cursor[sec as usize];
            if offset < *at {
                jumbled[sec as usize] = true;
            } else if offset > *at {
                fills.push((sec, *at, offset - *at));
            }
            *at = (*at).max(offset + size);
        }
        // The tail — the slack `--incremental` leaves after the last
        // contribution is padding too. Only for sections that received one:
        // the linker's own executable sections (`.plt`, `.iplt`) have none,
        // and their bytes are written by the code that knows what they are.
        for (i, at) in cursor.iter().enumerate() {
            if exec[i] && *at > 0 && layout.outsecs[i].size > *at && !jumbled[i] {
                fills.push((i as u32, *at, layout.outsecs[i].size - *at));
            }
        }
        if jumbled.iter().any(|&j| j) {
            fills.retain(|&(sec, _, _)| !jumbled[sec as usize]);
            let mut pieces: Vec<(u32, u64, u64)> = per_file
                .iter()
                .flatten()
                .copied()
                .filter(|&(sec, _, _)| jumbled[sec as usize])
                .collect();
            pieces.sort_unstable();
            let (mut sec, mut at) = (u32::MAX, 0u64);
            for (s, off, size) in pieces {
                if s != sec {
                    if sec != u32::MAX && layout.outsecs[sec as usize].size > at {
                        fills.push((sec, at, layout.outsecs[sec as usize].size - at));
                    }
                    (sec, at) = (s, 0);
                }
                if off > at {
                    fills.push((s, at, off - at));
                }
                at = at.max(off + size);
            }
            if sec != u32::MAX && layout.outsecs[sec as usize].size > at {
                fills.push((sec, at, layout.outsecs[sec as usize].size - at));
            }
        }
        // A range-extension veneer sits in exactly the kind of gap this
        // fills, and the closure that writes those runs beside this one.
        let mut veneer_spans: Vec<(usize, usize)> = layout
            .veneers
            .iter()
            .filter_map(|&(addr, _)| {
                let sec = layout
                    .outsecs
                    .iter()
                    .find(|s| addr >= s.addr && addr < s.addr + s.size)?;
                let at = (sec.offset + (addr - sec.addr)) as usize;
                Some((at, at + 12))
            })
            .collect();
        veneer_spans.sort_unstable();
        let base = out.as_mut_ptr() as usize;
        let out_len = out.len();
        let arch = layout.arch;
        let outsecs = &layout.outsecs;
        let veneer_spans = &veneer_spans;
        fills.par_iter().for_each(|&(sec, offset, len)| {
            let osec = &outsecs[sec as usize];
            let start = (osec.offset + offset) as usize;
            let end = (start + len as usize).min(out_len);
            let mut at = start;
            // SAFETY: `start..end` is a gap between two contributions of one
            // output section, so no copy job and no other worker writes it.
            let fill = |from: usize, to: usize| {
                if to > from {
                    let slice = unsafe {
                        std::slice::from_raw_parts_mut((base + from) as *mut u8, to - from)
                    };
                    bald_elf::code_fill(arch, slice);
                }
            };
            for &(vs, ve) in veneer_spans {
                if ve <= at || vs >= end {
                    continue;
                }
                fill(at, vs);
                at = at.max(ve);
            }
            fill(at, end);
        });
    };

    let content_side = || -> Result<()> {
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
                    code_fill_side(unsafe { std::slice::from_raw_parts_mut(ptr, len) })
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
            for job in &jobs {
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
            let overlap_merge =
                !reused && prepared_covers_output && retained_merge_bytes >= MERGE_OVERLAP_MIN_BYTES;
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
                        while next < end && jobs[next].out_off + jobs[next].size - base <= chunk_bytes {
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
                                let first_chunk = (osec.offset as usize).div_ceil(DIGEST_CHUNK).max(1);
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
                    let record = bald_input::cache::enabled();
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
                            bald_input::cache::record_jobs(obj.name, file_jobs);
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
                code_fill_side(unsafe { std::slice::from_raw_parts_mut(ptr, len) });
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
                let write_merge =
                    |((file_idx, shndx), fm): &(&(u32, u32), &FragMap), split: bool| -> Result<()> {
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
                        let page = ((slot_addr as i64 & !0xfff) - (stub_addr as i64 & !0xfff)) >> 12;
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
        r
    };

    // Metadata half, into `tail` (offsets shifted down by `symtab_off`).
    let tail_side = || {
        let tt0 = std::time::Instant::now();
        let tail_off = symtab_off as usize;
        // --- Symbol table and string table.
        if !strip {
            // Assemble .symtab/.strtab in place: [null sym] + locals +
            // globals, each name appended to the string table. Fresh mmap
            // pages are zero, so the null symbol and every NUL terminator
            // come for free. The per-chunk (count, name-bytes) totals give
            // every chunk its exact (symbol index, string offset) base, so
            // the scatter runs in PARALLEL — each unit writes a disjoint
            // range of both tables, and bytes land exactly where the serial
            // append put them (same file-then-global order).
            let (sym_region, str_region) =
                tail[..(shstrtab_off - symtab_off) as usize].split_at_mut(symtab_size as usize);
            // One entry's width in the FILE, which is the only place the two
            // ELF classes differ here: the table is built out of 64-bit
            // symbols either way and narrowed as each is stored.
            let stride = sym_size(layout.arch) as usize;
            let class32 = layout.arch.is_32bit();
            // On a reused mapping nothing is pre-zeroed: the null symbol,
            // the strtab's leading NUL, and every terminator are written
            // explicitly (free on a fresh mapping, required on reuse).
            sym_region[..stride].fill(0);
            str_region[0] = 0;
            struct TailView(*mut u8, *mut u8);
            unsafe impl Sync for TailView {}
            impl TailView {
                fn ptrs(&self) -> (*mut u8, *mut u8) {
                    (self.0, self.1)
                }
            }
            struct SymtabUnit<'a> {
                entries: &'a [(Sym, &'static [u8])],
                symbol_index: usize,
                string_offset: usize,
            }
            let view = TailView(sym_region.as_mut_ptr(), str_region.as_mut_ptr());
            let mut units = Vec::with_capacity(local_chunks.len() + global_meta.len());
            let (mut si, mut so) = (1usize, 1usize);
            for (i, chunk) in local_chunks.iter().enumerate() {
                units.push(SymtabUnit {
                    entries: chunk,
                    symbol_index: si,
                    string_offset: so,
                });
                si += chunk.len();
                so += local_meta[i];
            }
            for (i, chunk) in global_syms.chunks(gchunk).enumerate() {
                units.push(SymtabUnit {
                    entries: chunk,
                    symbol_index: si,
                    string_offset: so,
                });
                si += chunk.len();
                so += global_meta[i];
            }
            units.par_iter().for_each(|unit| {
                let (symp, strp) = view.ptrs();
                let (mut si, mut so) = (unit.symbol_index, unit.string_offset);
                for &(mut sym, name) in unit.entries {
                    sym.st_name = so as u32;
                    // SAFETY: unit ranges are disjoint by the prefix sums;
                    // each stays within the regions sized from the same
                    // sums. Names are copied with an inline word loop —
                    // the average symbol name is a few dozen bytes, and a
                    // memcpy call's fixed dispatch dominated at that size
                    // (~100k calls per large link).
                    unsafe {
                        let n = name.len();
                        let (s, d) = (name.as_ptr(), strp.add(so));
                        let mut i = 0;
                        if n >= 8 {
                            while i + 8 <= n {
                                d.add(i)
                                    .cast::<u64>()
                                    .write_unaligned(s.add(i).cast::<u64>().read_unaligned());
                                i += 8;
                            }
                            // Overlapping tail word covers the remainder.
                            d.add(n - 8)
                                .cast::<u64>()
                                .write_unaligned(s.add(n - 8).cast::<u64>().read_unaligned());
                        } else {
                            while i < n {
                                *d.add(i) = *s.add(i);
                                i += 1;
                            }
                        }
                        strp.add(so + n).write(0);
                        let slot = symp.add(si * stride);
                        if class32 {
                            slot.cast::<Sym32>().write_unaligned(Sym32::from(&sym));
                        } else {
                            slot.cast::<Sym>().write_unaligned(sym);
                        }
                    }
                    so += name.len() + 1;
                    si += 1;
                }
            });
        }
        // -z nosectionheader: the file ends with the last section. No
        // header table, and none of the name and symbol tables that only
        // a header table could have pointed at.
        if !no_shdrs {
            tail[(shstrtab_off - symtab_off) as usize
                ..(shstrtab_off - symtab_off) as usize + shstrtab.len()]
                .copy_from_slice(&shstrtab);
            // Alignment pad up to the section header table (<= 7 bytes).
            tail[(shstrtab_off - symtab_off) as usize + shstrtab.len()..(shoff - symtab_off) as usize]
                .fill(0);

            // Section metadata readers (readelf, gdb) expect: dynsym/rela link
            // to their string/symbol tables with the right entry sizes.
            let shdr_index = |name: &[u8]| -> u32 {
                layout
                    .order
                    .iter()
                    .position(|&i| layout.outsecs[i as usize].name == name)
                    .map(|p| (p + 1) as u32)
                    .unwrap_or(0)
            };
            let dynsym_shndx = shdr_index(b".dynsym");
            let dynstr_shndx = shdr_index(b".dynstr");

            // --emit-relocs sections point at the static symbol table and at the
            // section they describe, not at .dynsym like the loader's own.
            let symtab_shndx = layout.order.len() as u32 + 1;
            let shndx_of = |outsec: u32| -> u32 {
                layout
                    .order
                    .iter()
                    .position(|&i| i == outsec)
                    .map(|p| (p + 1) as u32)
                    .unwrap_or(0)
            };
            let emit_target: std::collections::BTreeMap<u32, u32> = layout
                .emit_relocs
                .iter()
                .map(|&(rela_sec, target, _)| (rela_sec, shndx_of(target)))
                .collect();

            let mut shdrs: Vec<Shdr> = vec![bytemuck::Zeroable::zeroed()];
            for (k, &i) in layout.order.iter().enumerate() {
                let osec = &layout.outsecs[i as usize];
                if let Some(&target) = emit_target.get(&i) {
                    shdrs.push(Shdr {
                        sh_name: name_offsets[k],
                        sh_type: if layout.arch.is_32bit() {
                            SHT_REL
                        } else {
                            SHT_RELA
                        },
                        sh_flags: osec.flags,
                        sh_addr: 0,
                        sh_offset: osec.offset,
                        sh_size: osec.size,
                        sh_link: symtab_shndx,
                        sh_info: target,
                        sh_addralign: osec.align,
                        // i386 emits REL here, eight bytes an entry.
                        sh_entsize: if layout.arch.is_32bit() {
                            REL32_SIZE
                        } else {
                            size_of::<Rela>() as u64
                        },
                    });
                    continue;
                }
                let word = layout.arch.word_size();
                let (sh_link, sh_info, sh_entsize) = match osec.sh_type {
                    SHT_DYNSYM => (dynstr_shndx, 1, sym_size(layout.arch)),
                    // A 32-bit image's dynamic relocations are REL: eight
                    // bytes, addend in the content.
                    SHT_RELA => (dynsym_shndx, 0, 24),
                    SHT_REL => (dynsym_shndx, 0, 8),
                    // .relr.dyn: 8-byte entries, no symbol table (relative only).
                    // sh_entsize MUST be 8 — bfd (gdb/objdump/strip) rejects the
                    // whole file as "not recognized" if a SHT_RELR section has
                    // entsize 0, even though the kernel loads it fine.
                    SHT_RELR | SHT_ANDROID_RELR => (0, 0, 8),
                    SHT_HASH => (dynsym_shndx, 0, 4),
                    SHT_GNU_HASH => (dynsym_shndx, 0, 0),
                    SHT_DYNAMIC => (dynstr_shndx, 0, word * 2),
                    SHT_GNU_VERSYM => (dynsym_shndx, 0, 2),
                    // sh_info = number of Verneed entries.
                    SHT_GNU_VERNEED => (
                        dynstr_shndx,
                        layout
                            .dynamic
                            .as_ref()
                            .map_or(0, |d| d.verneeds.len() as u32),
                        0,
                    ),
                    // sh_info = number of Verdef entries.
                    SHT_GNU_VERDEF => (
                        dynstr_shndx,
                        layout
                            .dynamic
                            .as_ref()
                            .map_or(0, |d| d.verdefs.len() as u32),
                        0,
                    ),
                    // The arrays are tables of pointers, and ld says so:
                    // an entry size of 8 is what a reader uses to walk one.
                    SHT_INIT_ARRAY | SHT_FINI_ARRAY | SHT_PREINIT_ARRAY => (0, 0, 8),
                    _ => (0, 0, 0),
                };
                // SHF_LINK_ORDER survives into the output, pointing at the
                // output section this one describes — the header a reader
                // needs to know the two run in parallel.
                let (sh_flags, sh_link) = match layout
                    .link_order_targets
                    .iter()
                    .find(|&&(sec, _)| sec == i)
                {
                    Some(&(_, target)) => (osec.flags | SHF_LINK_ORDER, shndx_of(target)),
                    None => (osec.flags, sh_link),
                };
                shdrs.push(Shdr {
                    sh_name: name_offsets[k],
                    sh_type: osec.sh_type,
                    sh_flags,
                    sh_addr: osec.addr,
                    sh_offset: osec.offset,
                    sh_size: osec.size,
                    sh_link,
                    sh_info,
                    sh_addralign: osec.align,
                    sh_entsize,
                });
            }
            let strtab_shndx = layout.order.len() as u32 + 2;
            shdrs.push(Shdr {
                sh_name: symtab_name,
                sh_type: SHT_SYMTAB,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: symtab_off,
                sh_size: symtab_size,
                sh_link: strtab_shndx,
                sh_info: first_global,
                sh_addralign: layout.arch.word_size(),
                sh_entsize: sym_size(layout.arch),
            });
            shdrs.push(Shdr {
                sh_name: strtab_name,
                sh_type: SHT_STRTAB,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: strtab_off,
                sh_size: strtab_size,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            });
            shdrs.push(Shdr {
                sh_name: shstrtab_name,
                sh_type: SHT_STRTAB,
                sh_flags: 0,
                sh_addr: 0,
                sh_offset: shstrtab_off,
                sh_size: shstrtab.len() as u64,
                sh_link: 0,
                sh_info: 0,
                sh_addralign: 1,
                sh_entsize: 0,
            });
            let narrowed: Vec<Shdr32>;
            let shdr_bytes: &[u8] = if layout.arch.is_32bit() {
                narrowed = shdrs.iter().map(Shdr32::from).collect();
                bytemuck::cast_slice(&narrowed)
            } else {
                bytemuck::cast_slice(&shdrs)
            };
            tail[shoff as usize - tail_off..shoff as usize - tail_off + shdr_bytes.len()]
                .copy_from_slice(shdr_bytes);
        }
        if dbg {
            eprintln!(
                "write.tail_side: {:.3} ms",
                tt0.elapsed().as_secs_f64() * 1e3
            );
        }
        hash_id.then(|| {
            let t = std::time::Instant::now();
            let tail_start = (tail_chunk * DIGEST_CHUNK - tail_off).min(tail.len());
            let r: Vec<DigestPartial> = tail[tail_start..]
                .par_chunks(DIGEST_CHUNK)
                .enumerate()
                .map(|(k, chunk)| {
                    let partial = digest_chunk_partial(tail_chunk + k, chunk);
                    #[cfg(target_os = "linux")]
                    if streaming_write && !giant_write {
                        let discard = chunk.len() & !4095;
                        if discard != 0 {
                            unsafe {
                                libc::madvise(
                                    chunk.as_ptr() as *mut libc::c_void,
                                    discard,
                                    libc::MADV_DONTNEED,
                                );
                            }
                        }
                    }
                    partial
                })
                .collect();
            if dbg {
                eprintln!(
                    "write.digest_tail: {:.3} ms",
                    t.elapsed().as_secs_f64() * 1e3
                );
            }
            r
        })
    };

    // Once each writer finishes, hash the full chunks final in its half while
    // the other arm is still working. Narrow pools leave the whole digest
    // until the end: competing with the tail there costs more than the overlap
    // saves. The wide path also finalizes its headers before hashing content,
    // so after the join only the chunk straddling the split remains.
    let ((content_res, dyn_eh_res, content_partials), tail_partials) = rayon::join(
        || {
            let (a, b) = rayon::join(content_side, dyn_eh_side);
            // Wide hash builds finalize the layout-only headers here, before
            // the content half is hashed, so chunk zero can join the early
            // digest. Narrow builds retain the cheaper post-join ordering.
            let (ptr, len) = content_view.raw_parts();
            // SAFETY: the tail arm writes only at or past `symtab_off`.
            let content = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
            if hash_id {
                write_elf_headers(content, layout, shoff, shnum);
            }
            let cp = (hash_id && a.is_ok() && b.is_ok()).then(|| {
                let t = std::time::Instant::now();
                // SAFETY: read-only view of [0, symtab_off); the tail arm
                // writes only at or past symtab_off.
                let r = if early_digest_discard {
                    (0..boundary_chunk)
                        .into_par_iter()
                        .map(|chunk| {
                            let partial = early_partials[chunk]
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .take();
                            partial.unwrap_or_else(|| {
                                let start = chunk * DIGEST_CHUNK;
                                let bytes = &content[start..start + DIGEST_CHUNK];
                                let partial = digest_chunk_partial(chunk, bytes);
                                // Pieces whose digest was produced by their
                                // writer already discarded their PTEs. Do the
                                // same here for only the uncovered chunks,
                                // spread across the digest workers, instead of
                                // serially revisiting the entire content map.
                                #[cfg(target_os = "linux")]
                                unsafe {
                                    libc::madvise(
                                        bytes.as_ptr() as *mut libc::c_void,
                                        bytes.len(),
                                        libc::MADV_DONTNEED,
                                    );
                                }
                                partial
                            })
                        })
                        .collect()
                } else {
                    digest_partials(&content[..symtab_off as usize], 0, boundary_chunk)
                };
                if dbg {
                    eprintln!(
                        "write.digest_pre: {:.3} ms",
                        t.elapsed().as_secs_f64() * 1e3
                    );
                }
                r
            });
            (a, b, cp)
        },
        tail_side,
    );
    // The prefetcher only touches addresses inside `map`, which must stay
    // mapped while it runs — stop it and wait (it re-checks the flag every
    // chunk, so this waits at most one madvise call).
    pop_stop.store(true, std::sync::atomic::Ordering::Relaxed);
    if let Some(h) = pop_handle {
        let _ = h.join();
    }
    content_res?;
    dyn_eh_res?;
    if let Some(e) = copy_err.into_inner().unwrap() {
        return Err(e);
    }
    mark("copy+reloc+tail");

    // --emit-relocs: the input relocations, rewritten against the output.
    // Their sections are non-alloc and nothing else writes them.
    for (rela_sec, _, entries) in &layout.emit_relocs {
        let osec = &layout.outsecs[*rela_sec as usize];
        let start = osec.offset as usize;
        let narrowed: Vec<Rel32>;
        let bytes: &[u8] = if layout.arch.is_32bit() {
            // REL, with the addend left in the section content — which is
            // where it already is, since applying a relocation writes over
            // exactly those bytes.
            narrowed = entries.iter().map(Rel32::from).collect();
            bytemuck::cast_slice(&narrowed)
        } else {
            bytemuck::cast_slice(entries)
        };
        if start + bytes.len() <= out.len() {
            out[start..start + bytes.len()].copy_from_slice(bytes);
        }
    }

    // Bytes a linker script contributes itself: `LONG(_start)` values, and
    // the fill pattern over the padding it left between input sections. Both
    // land in ranges no copy job owns, so they follow the content phase.
    // Padding inside executable sections: no-ops, so a disassembler walking
    // the section stays in step with the instructions after it. Before the
    // script's own writes, which outrank this when a script named a fill.
    for w in &layout.script_writes {
        let osec = &layout.outsecs[w.out_sec as usize];
        if osec.is_nobits() || w.plen == 0 {
            continue;
        }
        let start = (osec.offset + w.offset) as usize;
        let end = start + w.len as usize;
        if end > out.len() {
            continue;
        }
        let pattern = &w.pattern[..w.plen as usize];
        for (i, byte) in out[start..end].iter_mut().enumerate() {
            *byte = pattern[i % pattern.len()];
        }
    }
    if !layout.script_writes.is_empty() {
        mark("script_writes");
    }

    if !hash_id {
        write_elf_headers(out, layout, shoff, shnum);
    }

    // --- Build-ID: hash the finished output (descriptor region still zero)
    // and write the digest into the note. Must be the last write.
    if let Some(bi) = layout.build_id_sec {
        let desc = layout.outsecs[bi as usize].offset as usize + 16;
        // For the patch path: where the descriptor lives and whether it is
        // a content hash (which a patch must recompute).
        let kind = match &layout.build_id {
            Some(bald_args::BuildId::Hash(_)) => 1u8,
            Some(bald_args::BuildId::Hex(_)) => 2,
            None => 0,
        };
        let len = layout
            .build_id
            .as_ref()
            .map_or(0, |b| b.len().min(bald_layout_types::BUILD_ID_LEN));
        bald_input::cache::record_build_id(desc as u64, len as u32, kind);
        match &layout.build_id {
            // An explicit id is emitted verbatim; a hash id is a content hash
            // of the finished output, truncated to the style's length.
            Some(bald_args::BuildId::Hex(bytes)) => {
                out[desc..desc + bytes.len()].copy_from_slice(bytes);
            }
            Some(bald_args::BuildId::Hash(n)) => {
                let dt = std::time::Instant::now();
                let nchunks = out.len().div_ceil(DIGEST_CHUNK);
                let digest = match (&content_partials, &tail_partials) {
                    (Some(cp), Some(tp)) => {
                        let mut partials = Vec::with_capacity(nchunks);
                        partials.extend_from_slice(cp);
                        partials.extend(digest_partials(out, boundary_chunk, tail_chunk));
                        partials.extend_from_slice(tp);
                        debug_assert_eq!(partials.len(), nchunks);
                        digest_finish(&partials, out.len())
                    }
                    _ => build_id_digest(out),
                };
                if dbg {
                    eprintln!("write.digest: {:.3} ms", dt.elapsed().as_secs_f64() * 1e3);
                }
                let n = (*n).min(bald_layout_types::BUILD_ID_LEN);
                out[desc..desc + n].copy_from_slice(&digest[..n]);
            }
            None => {}
        }
    }

    mark("headers+tail");

    // No msync: the page cache is coherent for any subsequent reader, and
    // the kernel writes dirty pages back on its own. An explicit flush would
    // serialize on disk I/O for no correctness benefit.
    //
    // The munmap DOES stay on the critical path, and must: a writable shared
    // mapping holds the inode's writecount, so a build that links and then
    // executes the output gets ETXTBSY until it is gone. Leaking it into the
    // teardown child (tried, measured, reverted) made every "link then run"
    // racy — the benchmark harness caught it immediately.
    //
    // On Linux, discard the completed mapping's PTEs in parallel before the
    // final unmap. MADV_DONTNEED on a shared file mapping keeps the page-cache
    // contents (including dirty output bytes); it only drops this process's
    // translations. The final drop below still releases the inode writecount
    // before the caller is notified, while having far fewer PTEs left to tear
    // down serially.
    #[cfg(target_os = "linux")]
    if out.len() >= 8 << 20 && rayon::current_num_threads() >= 8 && !streaming_write {
        // Linux also runs on 16K/64K-page targets; MADV_DONTNEED rejects an
        // address that is not aligned to the host page size.
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page > 0 {
            let page = page as usize;
            let base = out.as_mut_ptr() as usize;
            let len = out.len();
            let pages = len.div_ceil(page);
            let parts = rayon::current_num_threads().min(pages);
            (0..parts).into_par_iter().for_each(|i| {
                let start = pages * i / parts * page;
                let end = (pages * (i + 1) / parts * page).min(len);
                if end > start {
                    // SAFETY: mmap bases and page-derived offsets are page aligned;
                    // every range lies within this live mapping and is disjoint.
                    unsafe {
                        libc::madvise(
                            (base + start) as *mut libc::c_void,
                            end - start,
                            libc::MADV_DONTNEED,
                        );
                    }
                }
            });
            mark("dontneed");
        }
    }
    drop(map);
    mark("unmap");
    Ok(())
}

fn write_elf_headers(out: &mut [u8], layout: &Layout, shoff: u64, shnum: u64) {
    // Everything below is built as 64-bit ELF and narrowed on the way out,
    // so there is one description of the image and one place where its class
    // is decided.
    let arch = layout.arch;
    let (ehdr_len, phdr_len) = (ehdr_size(arch), phdr_size(arch));
    let mut ident = [0u8; 16];
    ident[..4].copy_from_slice(&ELF_MAGIC);
    ident[4] = ELFCLASS64;
    ident[5] = ELFDATA2LSB;
    ident[6] = EV_CURRENT;
    if layout.gnu_osabi {
        ident[EI_OSABI] = ELFOSABI_GNU;
    }
    let ehdr = Ehdr {
        e_ident: ident,
        // PIE executables are ET_DYN so the loader relocates them (and ASLR
        // applies); non-PIE stays ET_EXEC.
        e_type: if layout.pie { 3 } else { ET_EXEC },
        e_machine: layout.arch.e_machine(),
        e_version: 1,
        e_entry: layout.entry_addr,
        e_phoff: ehdr_len,
        e_shoff: shoff,
        e_flags: layout.e_flags,
        e_ehsize: ehdr_len as u16,
        e_phentsize: phdr_len as u16,
        e_phnum: layout.phnum as u16,
        // With no section header table there is nothing to describe: the
        // entry size and the name-table index are zero too, as ld leaves
        // them under -z nosectionheader.
        e_shentsize: if shnum == 0 { 0 } else { shdr_size(arch) as u16 },
        e_shnum: shnum as u16,
        e_shstrndx: shnum.saturating_sub(1) as u16,
    };
    if arch.is_32bit() {
        let narrow = Ehdr32::from(&ehdr);
        out[..ehdr_len as usize].copy_from_slice(bytemuck::bytes_of(&narrow));
    } else {
        out[..ehdr_len as usize].copy_from_slice(bytemuck::bytes_of(&ehdr));
    }

    // A script's PHDRS command replaces the whole table: it named the
    // segments, their types, their order and what goes in them.
    if let Some(script) = &layout.script_phdrs {
        write_phdrs(out, arch, script);
        return;
    }
    // PT_PHDR and PT_INTERP must precede the LOADs.
    let mut phdrs: Vec<Phdr> = Vec::with_capacity(layout.phnum as usize);
    if let Some(d) = &layout.dynamic {
        phdrs.push(Phdr {
            p_type: PT_PHDR,
            p_flags: PF_R,
            p_offset: ehdr_len,
            p_vaddr: layout.base + ehdr_len,
            p_paddr: layout.base + ehdr_len,
            p_filesz: layout.phnum * phdr_len,
            p_memsz: layout.phnum * phdr_len,
            p_align: arch.word_size(),
        });
        if let Some(is) = d.interp_sec {
            let interp = &layout.outsecs[is as usize];
            phdrs.push(Phdr {
                p_type: PT_INTERP,
                p_flags: PF_R,
                p_offset: interp.offset,
                p_vaddr: interp.addr,
                p_paddr: interp.addr,
                p_filesz: interp.size,
                p_memsz: interp.size,
                p_align: 1,
            });
        }
    }
    phdrs.extend(layout.segments.iter().map(|seg| Phdr {
        p_type: PT_LOAD,
        p_flags: seg.flags,
        p_offset: seg.offset,
        p_vaddr: seg.vaddr,
        // Only a script's AT separates the two: firmware runs .data from RAM
        // and is flashed with it sitting in ROM.
        p_paddr: seg.paddr,
        p_filesz: seg.filesz,
        p_memsz: seg.memsz,
        // 1 under -N/-n: nothing in the image is page-separated, and saying
        // otherwise would claim an alignment the file does not have.
        p_align: layout.load_align,
    }));
    if layout.relro_size > 0 {
        phdrs.push(Phdr {
            p_type: PT_GNU_RELRO,
            p_flags: PF_R,
            p_offset: layout.relro_offset,
            p_vaddr: layout.relro_addr,
            p_paddr: layout.relro_addr,
            p_filesz: layout.relro_size,
            p_memsz: layout.relro_size,
            p_align: 1,
        });
    }
    if let Some(d) = &layout.dynamic {
        let dynsec = &layout.outsecs[d.dynamic_sec as usize];
        phdrs.push(Phdr {
            p_type: PT_DYNAMIC,
            p_flags: PF_R | PF_W,
            p_offset: dynsec.offset,
            p_vaddr: dynsec.addr,
            p_paddr: dynsec.addr,
            p_filesz: dynsec.size,
            p_memsz: dynsec.size,
            p_align: 8,
        });
    }
    if let Some(gp) = layout.gnu_property_sec {
        let note = &layout.outsecs[gp as usize];
        phdrs.push(Phdr {
            p_type: PT_GNU_PROPERTY,
            p_flags: PF_R,
            p_offset: note.offset,
            p_vaddr: note.addr,
            p_paddr: note.addr,
            p_filesz: note.size,
            p_memsz: note.size,
            p_align: 8,
        });
    }
    for &(offset, addr, size, align) in &layout.note_segs {
        phdrs.push(Phdr {
            p_type: PT_NOTE,
            p_flags: PF_R,
            p_offset: offset,
            p_vaddr: addr,
            p_paddr: addr,
            p_filesz: size,
            p_memsz: size,
            p_align: align,
        });
    }
    if let Some(hdr_sec) = layout.eh_hdr_sec {
        let hdr = &layout.outsecs[hdr_sec as usize];
        phdrs.push(Phdr {
            p_type: PT_GNU_EH_FRAME,
            p_flags: PF_R,
            p_offset: hdr.offset,
            p_vaddr: hdr.addr,
            p_paddr: hdr.addr,
            p_filesz: hdr.size,
            p_memsz: hdr.size,
            p_align: 4,
        });
    }
    if let Some(tls) = &layout.tls {
        phdrs.push(Phdr {
            p_type: PT_TLS,
            p_flags: PF_R,
            p_offset: tls.offset,
            p_vaddr: tls.vaddr,
            p_paddr: tls.vaddr,
            p_filesz: tls.filesz,
            p_memsz: tls.memsz,
            p_align: tls.align,
        });
    }
    phdrs.push(Phdr {
        p_type: PT_GNU_STACK,
        p_flags: PF_R | PF_W | if layout.stack_exec { PF_X } else { 0 },
        p_offset: 0,
        p_vaddr: 0,
        p_paddr: 0,
        p_filesz: 0,
        // `-z stack-size=N` asks the loader for a stack of N bytes, and this
        // header field is the whole of how that is said.
        p_memsz: layout.stack_size,
        p_align: 0,
    });
    write_phdrs(out, arch, &phdrs);
}

/// Put the program header table right behind the ELF header, at the width
/// the class calls for.
fn write_phdrs(out: &mut [u8], arch: bald_elf::Arch, phdrs: &[Phdr]) {
    let at = ehdr_size(arch) as usize;
    if arch.is_32bit() {
        let narrowed: Vec<Phdr32> = phdrs.iter().map(Phdr32::from).collect();
        let bytes: &[u8] = bytemuck::cast_slice(&narrowed);
        out[at..at + bytes.len()].copy_from_slice(bytes);
    } else {
        let bytes: &[u8] = bytemuck::cast_slice(phdrs);
        out[at..at + bytes.len()].copy_from_slice(bytes);
    }
}

/// The executable file ranges of an already-written output, and the machine
/// it is for: what a patch needs to fill slack the way the writer did.
fn patched_exec_ranges(map: &[u8]) -> (Arch, Vec<(usize, usize)>) {
    let arch = map
        .get(18..20)
        .map(|b| u16::from_le_bytes([b[0], b[1]]))
        .and_then(Arch::from_machine)
        .unwrap_or(Arch::X86_64);
    let ranges = (|| -> Option<Vec<(usize, usize)>> {
        let ehdr: &Ehdr = bytemuck::from_bytes(map.get(..EHDR_SIZE as usize)?);
        let start = ehdr.e_shoff as usize;
        let n = ehdr.e_shnum as usize;
        let shdrs: &[Shdr] = bytemuck::cast_slice(
            map.get(start..start.checked_add(n * std::mem::size_of::<Shdr>())?)?,
        );
        Some(
            shdrs
                .iter()
                .filter(|s| s.sh_flags & SHF_EXECINSTR != 0 && s.sh_type != SHT_NOBITS)
                .map(|s| (s.sh_offset as usize, (s.sh_offset + s.sh_size) as usize))
                .collect(),
        )
    })()
    .unwrap_or_default();
    (arch, ranges)
}

/// Incremental stage 2: apply a shape-preserving patch to the existing
/// output (see bald_input::cache's fingerprint section). For each drifted
/// section: save the previously APPLIED bytes over every relocation
/// window, copy the new input bytes into the section's recorded slot, and
/// restore the windows — with the link-visible state byte-identical, the
/// window bytes a full relink would produce are exactly the ones already
/// there. A content-hash build-id is then recomputed over the whole file
/// with the descriptor zeroed, replicating the full link's hash-then-write
/// order.
pub fn patch_output(path: &std::path::Path, plan: &bald_input::cache::PatchPlan) -> Result<()> {
    let file = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(path)
        .with_context(|| format!("cannot reopen output file {} to patch it", path.display()))?;
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file)? };
    let out_len = map.len();
    // Slack left behind by a section that shrank is filled the way a
    // from-scratch link fills it — no-ops inside executable sections, zero
    // elsewhere — or a patched output would stop matching the link it is
    // supposed to be identical to. The output's own section headers say
    // which ranges are executable.
    let (arch, exec_ranges) = patched_exec_ranges(&map);
    let refill = |map: &mut [u8], from: usize, to: usize| {
        if to <= from {
            return;
        }
        if exec_ranges.iter().any(|&(a, b)| from >= a && to <= b) {
            bald_elf::code_fill(arch, &mut map[from..to]);
        } else {
            map[from..to].fill(0);
        }
    };
    use bald_input::cache::PatchMode;
    for pf in &plan.files {
        for sec in &pf.secs {
            if sec.out_off == u64::MAX && !matches!(sec.mode, PatchMode::FieldWrites { .. }) {
                continue; // drift in a section the output does not contain
            }
            let off = sec.out_off as usize;
            match &sec.mode {
                PatchMode::Window { windows, zero_to } => {
                    let size = sec.size as usize;
                    let zero_to = *zero_to as usize;
                    if off.checked_add(size).is_none_or(|e| e > out_len)
                        || sec
                            .src_off
                            .checked_add(size)
                            .is_none_or(|e| e > pf.data.len())
                        || (zero_to > size && off.checked_add(zero_to).is_none_or(|e| e > out_len))
                    {
                        anyhow::bail!("patch plan out of bounds");
                    }
                    let saved: Vec<(usize, Vec<u8>)> = windows
                        .iter()
                        .map(|&(lo, hi)| (lo, map[off + lo..off + hi].to_vec()))
                        .collect();
                    map[off..off + size].copy_from_slice(&pf.data[sec.src_off..sec.src_off + size]);
                    for (lo, bytes) in saved {
                        map[off + lo..off + lo + bytes.len()].copy_from_slice(&bytes);
                    }
                    if zero_to > size {
                        refill(&mut map, off + size, off + zero_to);
                    }
                }
                PatchMode::FieldWrites { writes } => {
                    for &(off, val, width) in writes {
                        let (o, w) = (off as usize, width as usize);
                        if w > 8 || o.checked_add(w).is_none_or(|e| e > out_len) {
                            anyhow::bail!("field repair out of bounds");
                        }
                        map[o..o + w].copy_from_slice(&val.to_le_bytes()[..w]);
                    }
                }
                PatchMode::Resize {
                    new_size,
                    slot,
                    transplants,
                    ..
                } => {
                    let (old_size, new_size, slot) =
                        (sec.size as usize, *new_size as usize, *slot as usize);
                    if off.checked_add(slot).is_none_or(|e| e > out_len)
                        || sec
                            .src_off
                            .checked_add(new_size)
                            .is_none_or(|e| e > pf.data.len())
                        || new_size > slot
                        || old_size > slot
                    {
                        anyhow::bail!("patch plan out of bounds");
                    }
                    // Recover every relocation's applied value from its OLD
                    // output position BEFORE overwriting, then place it at
                    // the new position: PC-relative stored values shift by
                    // exactly (old_off - new_off) — same section base on
                    // both sides — and absolute values copy verbatim. The
                    // shifted value is range-rechecked; failure aborts the
                    // patch and the caller runs the full link. The planner
                    // has already reduced target relocation numbers to raw
                    // integer semantics; instruction relocations never get
                    // here.
                    use bald_input::cache::PatchReloc;
                    let mut writes: Vec<(usize, u64, u32)> = Vec::with_capacity(transplants.len());
                    for &(old_off, new_off, kind) in transplants {
                        let delta = old_off as i64 - new_off as i64;
                        let (v, width): (u64, u32) = match kind {
                            PatchReloc::Pc(2) => {
                                let old = i16::from_le_bytes(
                                    map[off + old_off as usize..off + old_off as usize + 2]
                                        .try_into()
                                        .unwrap(),
                                ) as i64;
                                let adj = old + delta;
                                if adj < i16::MIN as i64 || adj > i16::MAX as i64 {
                                    anyhow::bail!("transplanted PC16 out of range");
                                }
                                (adj as u16 as u64, 2)
                            }
                            PatchReloc::Pc(4) => {
                                let old = i32::from_le_bytes(
                                    map[off + old_off as usize..off + old_off as usize + 4]
                                        .try_into()
                                        .unwrap(),
                                ) as i64;
                                let adj = old + delta;
                                if adj < i32::MIN as i64 || adj > i32::MAX as i64 {
                                    anyhow::bail!("transplanted PC32 out of range");
                                }
                                (adj as u32 as u64, 4)
                            }
                            PatchReloc::Pc(8) => {
                                let old = i64::from_le_bytes(
                                    map[off + old_off as usize..off + old_off as usize + 8]
                                        .try_into()
                                        .unwrap(),
                                );
                                (old.wrapping_add(delta) as u64, 8)
                            }
                            PatchReloc::Abs(width @ (2 | 4 | 8)) => {
                                let width = width as usize;
                                let mut bytes = [0u8; 8];
                                let start = off + old_off as usize;
                                bytes[..width].copy_from_slice(
                                    map.get(start..start + width).ok_or_else(|| {
                                        anyhow::anyhow!("absolute transplant out of bounds")
                                    })?,
                                );
                                (u64::from_le_bytes(bytes), width as u32)
                            }
                            _ => anyhow::bail!("invalid relocation transplant width"),
                        };
                        writes.push((off + new_off as usize, v, width));
                    }
                    map[off..off + new_size]
                        .copy_from_slice(&pf.data[sec.src_off..sec.src_off + new_size]);
                    refill(&mut map, off + new_size, off + slot);
                    for (pos, v, width) in writes {
                        map[pos..pos + width as usize]
                            .copy_from_slice(&v.to_le_bytes()[..width as usize]);
                    }
                }
            }
        }
    }
    if let Some((desc_off, desc_len)) = plan.build_id {
        let (o, n) = (desc_off as usize, desc_len as usize);
        if o.checked_add(n).is_none_or(|e| e > out_len) {
            anyhow::bail!("build-id descriptor out of bounds");
        }
        map[o..o + n].fill(0);
        let digest = build_id_digest(&map);
        map[o..o + n].copy_from_slice(&digest[..n]);
    }
    // No flush: the page cache is coherent for any subsequent reader and
    // the kernel writes dirty pages back on its own — the same policy as
    // the full link's write path (an msync here measured 400 ms of
    // synchronous writeback on a 47 MB output).
    drop(map);
    // Match a full link's observable result: the file was written to.
    let _ = file.set_times(std::fs::FileTimes::new().set_modified(std::time::SystemTime::now()));
    Ok(())
}

/// A build-id needs stable, well-distributed change detection, not password
/// hashing. Eight independent 128-bit streams fold 128 bytes per iteration;
/// AES-NI supplies the nonlinear byte diffusion in eight instructions and the
/// independent accumulators hide its latency. Chunks remain independently
/// hashable and can therefore overlap the metadata tail above. The portable
/// AES-round fallback produces exactly the same bytes on other targets.
const DIGEST_CHUNK: usize = 1 << 20;
const DIGEST_LANES: usize = 8;
const DIGEST_PRIME64: u64 = 0x0000_0100_0000_01b3;
type DigestPartial = [[u8; 16]; DIGEST_LANES];

const AES_SBOX: [u8; 256] = [
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5, 0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76,
    0xca, 0x82, 0xc9, 0x7d, 0xfa, 0x59, 0x47, 0xf0, 0xad, 0xd4, 0xa2, 0xaf, 0x9c, 0xa4, 0x72, 0xc0,
    0xb7, 0xfd, 0x93, 0x26, 0x36, 0x3f, 0xf7, 0xcc, 0x34, 0xa5, 0xe5, 0xf1, 0x71, 0xd8, 0x31, 0x15,
    0x04, 0xc7, 0x23, 0xc3, 0x18, 0x96, 0x05, 0x9a, 0x07, 0x12, 0x80, 0xe2, 0xeb, 0x27, 0xb2, 0x75,
    0x09, 0x83, 0x2c, 0x1a, 0x1b, 0x6e, 0x5a, 0xa0, 0x52, 0x3b, 0xd6, 0xb3, 0x29, 0xe3, 0x2f, 0x84,
    0x53, 0xd1, 0x00, 0xed, 0x20, 0xfc, 0xb1, 0x5b, 0x6a, 0xcb, 0xbe, 0x39, 0x4a, 0x4c, 0x58, 0xcf,
    0xd0, 0xef, 0xaa, 0xfb, 0x43, 0x4d, 0x33, 0x85, 0x45, 0xf9, 0x02, 0x7f, 0x50, 0x3c, 0x9f, 0xa8,
    0x51, 0xa3, 0x40, 0x8f, 0x92, 0x9d, 0x38, 0xf5, 0xbc, 0xb6, 0xda, 0x21, 0x10, 0xff, 0xf3, 0xd2,
    0xcd, 0x0c, 0x13, 0xec, 0x5f, 0x97, 0x44, 0x17, 0xc4, 0xa7, 0x7e, 0x3d, 0x64, 0x5d, 0x19, 0x73,
    0x60, 0x81, 0x4f, 0xdc, 0x22, 0x2a, 0x90, 0x88, 0x46, 0xee, 0xb8, 0x14, 0xde, 0x5e, 0x0b, 0xdb,
    0xe0, 0x32, 0x3a, 0x0a, 0x49, 0x06, 0x24, 0x5c, 0xc2, 0xd3, 0xac, 0x62, 0x91, 0x95, 0xe4, 0x79,
    0xe7, 0xc8, 0x37, 0x6d, 0x8d, 0xd5, 0x4e, 0xa9, 0x6c, 0x56, 0xf4, 0xea, 0x65, 0x7a, 0xae, 0x08,
    0xba, 0x78, 0x25, 0x2e, 0x1c, 0xa6, 0xb4, 0xc6, 0xe8, 0xdd, 0x74, 0x1f, 0x4b, 0xbd, 0x8b, 0x8a,
    0x70, 0x3e, 0xb5, 0x66, 0x48, 0x03, 0xf6, 0x0e, 0x61, 0x35, 0x57, 0xb9, 0x86, 0xc1, 0x1d, 0x9e,
    0xe1, 0xf8, 0x98, 0x11, 0x69, 0xd9, 0x8e, 0x94, 0x9b, 0x1e, 0x87, 0xe9, 0xce, 0x55, 0x28, 0xdf,
    0x8c, 0xa1, 0x89, 0x0d, 0xbf, 0xe6, 0x42, 0x68, 0x41, 0x99, 0x2d, 0x0f, 0xb0, 0x54, 0xbb, 0x16,
];

#[inline]
fn digest_seeds(ci: usize) -> DigestPartial {
    let x = (ci as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
    std::array::from_fn(|lane| {
        let a = 0x243f_6a88_85a3_08d3u64
            ^ x.rotate_left((lane * 7) as u32)
            ^ (lane as u64).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        let b = 0x1319_8a2e_0370_7344u64
            ^ x.rotate_right((lane * 9) as u32)
            ^ (lane as u64).wrapping_mul(0x94d0_49bb_1331_11eb);
        let mut out = [0u8; 16];
        out[..8].copy_from_slice(&a.to_le_bytes());
        out[8..].copy_from_slice(&b.to_le_bytes());
        out
    })
}

#[inline]
fn aes_xtime(x: u8) -> u8 {
    (x << 1) ^ (0x1b & (0u8.wrapping_sub(x >> 7)))
}

fn digest_aes_round(state: [u8; 16], key: &[u8; 16]) -> [u8; 16] {
    let mut shifted = [0u8; 16];
    for c in 0..4 {
        for r in 0..4 {
            shifted[4 * c + r] = AES_SBOX[state[4 * ((c + r) & 3) + r] as usize];
        }
    }
    let mut out = [0u8; 16];
    for c in 0..4 {
        let i = 4 * c;
        let [a, b, c_, d] = shifted[i..i + 4].try_into().unwrap();
        let all = a ^ b ^ c_ ^ d;
        out[i] = a ^ all ^ aes_xtime(a ^ b) ^ key[i];
        out[i + 1] = b ^ all ^ aes_xtime(b ^ c_) ^ key[i + 1];
        out[i + 2] = c_ ^ all ^ aes_xtime(c_ ^ d) ^ key[i + 2];
        out[i + 3] = d ^ all ^ aes_xtime(d ^ a) ^ key[i + 3];
    }
    out
}

fn digest_tail(mut h: DigestPartial, chunk: &[u8], mut off: usize) -> DigestPartial {
    let mut lane = (off / 16) & (DIGEST_LANES - 1);
    while off + 16 <= chunk.len() {
        let key: &[u8; 16] = chunk[off..off + 16].try_into().unwrap();
        h[lane] = digest_aes_round(h[lane], key);
        off += 16;
        lane = (lane + 1) & (DIGEST_LANES - 1);
    }
    if off < chunk.len() {
        let mut key = [0u8; 16];
        key[..chunk.len() - off].copy_from_slice(&chunk[off..]);
        h[lane] = digest_aes_round(h[lane], &key);
    }
    h
}

fn digest_chunk_scalar(ci: usize, chunk: &[u8]) -> DigestPartial {
    digest_tail(digest_seeds(ci), chunk, 0)
}

#[cfg(target_arch = "x86_64")]
#[target_feature(enable = "aes")]
unsafe fn digest_chunk_aes(ci: usize, chunk: &[u8]) -> DigestPartial {
    use std::arch::x86_64::{__m128i, _mm_aesenc_si128, _mm_loadu_si128, _mm_storeu_si128};

    let mut h = digest_seeds(ci);
    let mut off = 0usize;
    // SAFETY: all vector accesses are unaligned; the loop bound proves each
    // 16-byte input load in range and `h` is exactly 128 writable bytes.
    unsafe {
        let mut s0 = _mm_loadu_si128(h[0].as_ptr().cast::<__m128i>());
        let mut s1 = _mm_loadu_si128(h[1].as_ptr().cast::<__m128i>());
        let mut s2 = _mm_loadu_si128(h[2].as_ptr().cast::<__m128i>());
        let mut s3 = _mm_loadu_si128(h[3].as_ptr().cast::<__m128i>());
        let mut s4 = _mm_loadu_si128(h[4].as_ptr().cast::<__m128i>());
        let mut s5 = _mm_loadu_si128(h[5].as_ptr().cast::<__m128i>());
        let mut s6 = _mm_loadu_si128(h[6].as_ptr().cast::<__m128i>());
        let mut s7 = _mm_loadu_si128(h[7].as_ptr().cast::<__m128i>());
        while off + 128 <= chunk.len() {
            let p = chunk.as_ptr().add(off);
            s0 = _mm_aesenc_si128(s0, _mm_loadu_si128(p.cast::<__m128i>()));
            s1 = _mm_aesenc_si128(s1, _mm_loadu_si128(p.add(16).cast::<__m128i>()));
            s2 = _mm_aesenc_si128(s2, _mm_loadu_si128(p.add(32).cast::<__m128i>()));
            s3 = _mm_aesenc_si128(s3, _mm_loadu_si128(p.add(48).cast::<__m128i>()));
            s4 = _mm_aesenc_si128(s4, _mm_loadu_si128(p.add(64).cast::<__m128i>()));
            s5 = _mm_aesenc_si128(s5, _mm_loadu_si128(p.add(80).cast::<__m128i>()));
            s6 = _mm_aesenc_si128(s6, _mm_loadu_si128(p.add(96).cast::<__m128i>()));
            s7 = _mm_aesenc_si128(s7, _mm_loadu_si128(p.add(112).cast::<__m128i>()));
            off += 128;
        }
        _mm_storeu_si128(h[0].as_mut_ptr().cast::<__m128i>(), s0);
        _mm_storeu_si128(h[1].as_mut_ptr().cast::<__m128i>(), s1);
        _mm_storeu_si128(h[2].as_mut_ptr().cast::<__m128i>(), s2);
        _mm_storeu_si128(h[3].as_mut_ptr().cast::<__m128i>(), s3);
        _mm_storeu_si128(h[4].as_mut_ptr().cast::<__m128i>(), s4);
        _mm_storeu_si128(h[5].as_mut_ptr().cast::<__m128i>(), s5);
        _mm_storeu_si128(h[6].as_mut_ptr().cast::<__m128i>(), s6);
        _mm_storeu_si128(h[7].as_mut_ptr().cast::<__m128i>(), s7);
    }
    digest_tail(h, chunk, off)
}

fn digest_chunk_partial(ci: usize, chunk: &[u8]) -> DigestPartial {
    #[cfg(target_arch = "x86_64")]
    if std::arch::is_x86_feature_detected!("aes") {
        // SAFETY: guarded by the runtime AES-NI test.
        return unsafe { digest_chunk_aes(ci, chunk) };
    }
    digest_chunk_scalar(ci, chunk)
}

fn digest_partials(data: &[u8], from: usize, to: usize) -> Vec<DigestPartial> {
    let lo = (from * DIGEST_CHUNK).min(data.len());
    let hi = (to * DIGEST_CHUNK).min(data.len());
    digest_partials_from(&data[lo..hi], from)
}

fn digest_partials_from(data: &[u8], first_chunk: usize) -> Vec<DigestPartial> {
    data.par_chunks(DIGEST_CHUNK)
        .enumerate()
        .map(|(k, chunk)| digest_chunk_partial(first_chunk + k, chunk))
        .collect()
}

#[inline]
fn digest_avalanche(mut x: u64) -> u64 {
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

fn digest_finish(partials: &[DigestPartial], len: usize) -> [u8; bald_layout_types::BUILD_ID_LEN] {
    let mut h = [
        0x243f_6a88_85a3_08d3u64,
        0x1319_8a2e_0370_7344,
        0xa409_3822_299f_31d0,
    ];
    for (ci, p) in partials.iter().enumerate() {
        for (lane, lane_hash) in p.iter().enumerate() {
            let tag = ((ci as u64) << 32) ^ (lane as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15);
            let lo = u64::from_le_bytes(lane_hash[..8].try_into().unwrap()) ^ tag;
            let hi = u64::from_le_bytes(lane_hash[8..].try_into().unwrap()) ^ tag.rotate_left(29);
            let d = lane % 3;
            h[d] = (h[d] ^ digest_avalanche(lo))
                .wrapping_mul(DIGEST_PRIME64)
                .rotate_left(17);
            let e = (d + 1) % 3;
            h[e] = (h[e] ^ digest_avalanche(hi))
                .wrapping_mul(DIGEST_PRIME64)
                .rotate_left(23);
        }
    }
    let all = h[0] ^ h[1].rotate_left(21) ^ h[2].rotate_left(43) ^ len as u64;
    for (lane, v) in h.iter_mut().enumerate() {
        *v = digest_avalanche(*v ^ all.rotate_left((lane * 19) as u32));
    }
    let mut bytes = [0u8; 24];
    for (lane, v) in h.iter().enumerate() {
        bytes[lane * 8..lane * 8 + 8].copy_from_slice(&v.to_le_bytes());
    }
    let mut out = [0u8; bald_layout_types::BUILD_ID_LEN];
    out.copy_from_slice(&bytes[..bald_layout_types::BUILD_ID_LEN]);
    out
}

fn build_id_digest(data: &[u8]) -> [u8; bald_layout_types::BUILD_ID_LEN] {
    let partials = digest_partials(data, 0, data.len().div_ceil(DIGEST_CHUNK));
    digest_finish(&partials, data.len())
}

/// Copy equal-length byte slices; small copies use an inline unaligned-word
/// loop instead of a memcpy call (whose fixed dispatch cost dominates below
/// a couple hundred bytes — measured on the many-object workload, where the
/// output is assembled from tens of thousands of sub-100-byte pieces).
///
/// Non-temporal stores were tried here and cannot pay, for that same reason.
/// The motivation is real: an ordinary store fetches the destination line
/// first, so a copy moves ~3N bytes where 2N would do, and `content.copy`
/// scales only 3.06x from 1 to 16 workers (12.80 -> 4.19 ms on the mold
/// self-link, ~35 GB/s) — it is bandwidth-bound. But streaming stores need
/// long contiguous runs to beat the alignment prologue and the fence, and
/// the output has none: instrumented on that link, copies of 8 KB or more
/// account for 3,788,687 bytes of a 49,332,264-byte output — 7.7%. Gating
/// them to relocation-free sections (so `apply_relocations` never refetches
/// what was streamed past) cuts that to 249,720 bytes, 0.5%. Both variants
/// measured byte-identical and inside the control band on the write timer.
///
/// Hashing the build-id digest early, while the written bytes are still
/// resident, is blocked for a related reason: the digest's 764,479 LL read
/// misses are ~100% capacity, but a chunk can only be hashed once every
/// writer of its bytes is done, and on that link 0 of 30 one-megabyte chunks
/// are written by copy jobs alone — GOT, merge fragments and blobs are
/// interleaved throughout. (A debug Rust link reaches 22 of 43.)
#[inline]
fn copy_bytes(dst: &mut [u8], src: &[u8]) {
    let n = dst.len();
    debug_assert_eq!(n, src.len());
    if n >= 256 {
        dst.copy_from_slice(src);
        return;
    }
    // SAFETY: equal lengths (asserted above in debug; both slices are `n`
    // bytes by the callers' construction), disjoint (output mmap vs input
    // arena/mmap), and unaligned reads/writes are explicit.
    unsafe {
        let d = dst.as_mut_ptr();
        let s = src.as_ptr();
        let mut i = 0usize;
        while i + 8 <= n {
            (d.add(i).cast::<u64>()).write_unaligned(s.add(i).cast::<u64>().read_unaligned());
            i += 8;
        }
        if i < n {
            if n >= 8 {
                // Overlapping tail word covers the remainder.
                d.add(n - 8)
                    .cast::<u64>()
                    .write_unaligned(s.add(n - 8).cast::<u64>().read_unaligned());
            } else {
                while i < n {
                    *d.add(i) = *s.add(i);
                    i += 1;
                }
            }
        }
    }
}

/// Files whose deletion is deferred until the link's real work is done —
/// the renamed-aside previous output. Unlinking it evicts every resident
/// page of a file the size of the one being written, and on kernels that
/// zero pages as they free (init_on_free) that measured ~40% of the
/// link's total CPU when it ran on a helper thread DURING the link.
/// main() drains this after the parent has been notified, so the cost
/// lands in the lingering teardown child, off the build's critical path.
static DEFERRED_UNLINK: std::sync::Mutex<Vec<std::path::PathBuf>> =
    std::sync::Mutex::new(Vec::new());

/// Take the paths queued for post-notify deletion (see DEFERRED_UNLINK).
pub fn take_deferred_unlinks() -> Vec<std::path::PathBuf> {
    std::mem::take(
        &mut DEFERRED_UNLINK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()),
    )
}

/// Reserve and fault an estimated fresh output while the link computes its
/// exact layout. The same mapping is handed to `write`, so every page reached
/// here removes a serialized shared-mapping write fault from the output path.
pub struct LayoutPrepopulate {
    stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
    handle: Option<std::thread::JoinHandle<(std::fs::File, MmapMut)>>,
    cleanup_path: Option<std::path::PathBuf>,
    dev: u64,
    ino: u64,
}

impl LayoutPrepopulate {
    /// Returns `None` when the output already exists or the filesystem cannot
    /// reserve the estimate. Those cases retain the ordinary late-open path.
    pub fn start(path: &Path, len: usize, workers: usize) -> Result<Option<Self>> {
        Self::start_impl(path, len, workers, true)
    }

    /// Moderate-output route: create the estimated sparse mapping without
    /// synchronously reserving every extent first. A generous free-space check
    /// keeps the speculative page touches away from nearly-full filesystems.
    pub fn start_sparse(path: &Path, len: usize, workers: usize) -> Result<Option<Self>> {
        if !cfg!(target_os = "linux") {
            return Ok(None);
        }
        Self::start_impl(path, len, workers, false)
    }

    fn start_impl(path: &Path, len: usize, workers: usize, reserve: bool) -> Result<Option<Self>> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create_new(true);
        #[cfg(unix)]
        options.mode(0o755);
        let file = match options.open(path) {
            Ok(file) => file,
            Err(_) => return Ok(None),
        };
        let metadata = file.metadata()?;
        let Some((dev, ino)) = file_identity(&file, &metadata) else {
            drop(file);
            return Ok(None);
        };
        let cleanup = || remove_if_same_file(path, dev, ino);
        #[cfg(target_os = "linux")]
        if !reserve {
            let mut stat = std::mem::MaybeUninit::<libc::statvfs>::uninit();
            let rc = unsafe { libc::fstatvfs(file.as_raw_fd(), stat.as_mut_ptr()) };
            let available = if rc == 0 {
                let stat = unsafe { stat.assume_init() };
                stat.f_bavail.saturating_mul(stat.f_frsize)
            } else {
                0
            };
            if available < (len as u64).saturating_mul(4) {
                cleanup();
                return Ok(None);
            }
        }
        if file.set_len(len as u64).is_err() {
            cleanup();
            return Ok(None);
        }
        // The early giant-output route reserves the entire estimate before its
        // direct stores. The sparse moderate route instead passed the 4x
        // free-space guard above; repeating fallocate would erase its advantage.
        #[cfg(target_os = "linux")]
        if reserve && unsafe { libc::fallocate(file.as_raw_fd(), 0, 0, len as libc::off_t) } != 0 {
            cleanup();
            return Ok(None);
        }
        let mut map = match unsafe { MmapMut::map_mut(&file) } {
            Ok(map) => map,
            Err(_) => {
                cleanup();
                return Ok(None);
            }
        };
        let workers = std::env::var("BALD_LAYOUT_PREPOPULATE_THREADS")
            .ok()
            .and_then(|v| v.parse::<usize>().ok())
            .unwrap_or(workers)
            .clamp(1, 32);
        let page_size = system_page_size();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let thread_stop = stop.clone();
        let handle = std::thread::spawn(move || {
            const CHUNK: usize = 2 << 20;
            let base = map.as_mut_ptr() as usize;
            let len = map.len();
            let next = std::sync::atomic::AtomicUsize::new(0);
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    let next = &next;
                    let stop = &thread_stop;
                    scope.spawn(move || {
                        loop {
                            if stop.load(std::sync::atomic::Ordering::Relaxed) {
                                break;
                            }
                            let off = next.fetch_add(CHUNK, std::sync::atomic::Ordering::Relaxed);
                            if off >= len {
                                break;
                            }
                            let end = (off + CHUNK).min(len);
                            let mut page = off;
                            while page < end {
                                if page != off
                                    && (page - off).is_multiple_of(64 << 10)
                                    && stop.load(std::sync::atomic::Ordering::Relaxed)
                                {
                                    break;
                                }
                                // A newly extended file reads as zero. Storing
                                // that same byte installs its writable PTE.
                                unsafe {
                                    std::ptr::write_volatile((base + page) as *mut u8, 0);
                                }
                                page += page_size;
                            }
                        }
                    });
                }
            });
            (file, map)
        });
        Ok(Some(Self {
            stop,
            handle: Some(handle),
            cleanup_path: Some(path.to_owned()),
            dev,
            ino,
        }))
    }

    pub fn finish(mut self) -> Result<(std::fs::File, MmapMut)> {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            let result = handle
                .join()
                .map_err(|_| anyhow::anyhow!("output prepopulate thread panicked"));
            if result.is_ok() {
                self.cleanup_path = None;
            }
            return result;
        }
        bail!("output prepopulate thread was already joined")
    }
}

impl Drop for LayoutPrepopulate {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        if let Some(handle) = self.handle.take() {
            drop(handle.join());
        }
        if let Some(path) = self.cleanup_path.take() {
            remove_if_same_file(&path, self.dev, self.ino);
        }
    }
}

fn remove_if_same_file(path: &Path, dev: u64, ino: u64) {
    let same = std::fs::File::open(path).is_ok_and(|file| {
        file.metadata()
            .is_ok_and(|metadata| file_identity(&file, &metadata) == Some((dev, ino)))
    });
    if same {
        drop(std::fs::remove_file(path));
    }
}

/// Rename any existing output aside (an O_TRUNC open would stall while the
/// kernel frees every resident page) and open a fresh inode; the aside file
/// is deleted after the parent process has been released (see
/// DEFERRED_UNLINK). See the caller's join: this runs concurrently with
/// symbol collection.
#[cfg(unix)]
fn open_output(path: &Path) -> Result<(std::fs::File, bool)> {
    // Relink fast path: REUSE the existing output inode. Its page cache is
    // already allocated, so the mapping faults in without page allocation
    // or zeroing, and no displaced inode needs evicting (whose page-freeing
    // is a full-file memset on init_on_free kernels — measured 40% of the
    // link's CPU before it was deferred, and it still lands on the machine
    // somewhere). The caller restores the fresh-mapping zero contract by
    // explicitly zeroing every byte no copy job covers. Reuse wants exactly
    // the permissions a fresh create would produce, a plain file, and a
    // writable open — ETXTBSY (relinking a running binary), symlinks, and
    // odd modes all fall back to the rename-aside + fresh-inode path.
    use std::os::unix::fs::MetadataExt;
    if let Ok(m) = std::fs::symlink_metadata(path) {
        if m.is_file()
            && m.mode() & 0o7777 == 0o755
            && m.nlink() == 1
            && let Ok(f) = OpenOptions::new().read(true).write(true).open(path)
        {
            return Ok((f, true));
        }
        if !m.is_dir() {
            let mut tmp = path.as_os_str().to_owned();
            tmp.push(format!(".bald-old-{}", std::process::id()));
            let tmp = std::path::PathBuf::from(tmp);
            std::fs::rename(path, &tmp)
                .with_context(|| format!("cannot replace output file {}", path.display()))?;
            DEFERRED_UNLINK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(tmp);
        }
    }
    let f = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o755)
        .open(path)
        .with_context(|| format!("cannot create output file {}", path.display()))?;
    Ok((f, false))
}

#[cfg(windows)]
fn open_output(path: &Path) -> Result<(std::fs::File, bool)> {
    use std::os::windows::fs::MetadataExt;
    use windows_sys::Win32::Storage::FileSystem::FILE_ATTRIBUTE_REPARSE_POINT;

    if let Ok(metadata) = std::fs::symlink_metadata(path) {
        if metadata.is_file()
            && metadata.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT == 0
            && let Ok(file) = OpenOptions::new().read(true).write(true).open(path)
            && windows_single_link(&file)
        {
            return Ok((file, true));
        }
        if !metadata.is_dir() {
            let mut temporary = path.as_os_str().to_owned();
            temporary.push(format!(".bald-old-{}", std::process::id()));
            let temporary = std::path::PathBuf::from(temporary);
            std::fs::rename(path, &temporary)
                .with_context(|| format!("cannot replace output file {}", path.display()))?;
            DEFERRED_UNLINK
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .push(temporary);
        }
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
        .with_context(|| format!("cannot create output file {}", path.display()))?;
    Ok((file, false))
}

#[cfg(unix)]
fn file_identity(_file: &std::fs::File, metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    Some((metadata.dev(), metadata.ino()))
}

#[cfg(windows)]
fn windows_file_information(
    file: &std::fs::File,
) -> Option<windows_sys::Win32::Storage::FileSystem::BY_HANDLE_FILE_INFORMATION> {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::GetFileInformationByHandle;

    let mut information = unsafe { std::mem::zeroed() };
    let ok = unsafe {
        GetFileInformationByHandle(file.as_raw_handle() as _, &mut information)
    };
    (ok != 0).then_some(information)
}

#[cfg(windows)]
fn file_identity(file: &std::fs::File, _metadata: &std::fs::Metadata) -> Option<(u64, u64)> {
    windows_file_information(file).map(|information| {
        let index = ((information.nFileIndexHigh as u64) << 32)
            | information.nFileIndexLow as u64;
        (information.dwVolumeSerialNumber as u64, index)
    })
}

#[cfg(windows)]
fn windows_single_link(file: &std::fs::File) -> bool {
    windows_file_information(file).is_some_and(|information| information.nNumberOfLinks == 1)
}

#[cfg(unix)]
fn system_page_size() -> usize {
    unsafe { libc::sysconf(libc::_SC_PAGESIZE) }.max(1) as usize
}

#[cfg(windows)]
fn system_page_size() -> usize {
    use windows_sys::Win32::System::SystemInformation::{GetSystemInfo, SYSTEM_INFO};
    let mut information = unsafe { std::mem::zeroed::<SYSTEM_INFO>() };
    unsafe { GetSystemInfo(&mut information) };
    (information.dwPageSize as usize).max(1)
}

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
pub fn compress_sections(
    files: &[FileRef],
    resolution: &Resolution,
    layout: &mut Layout,
    debug: bald_args::DebugCompress,
    rules: &[(bald_version_script::Pattern, bald_args::DebugCompress)],
) -> Vec<(u32, Vec<u8>)> {
    // What to do with one output section: `--compress-debug-sections` speaks
    // for `.debug*`, and a later `--compress-sections` rule overrides it —
    // including with `none`, which is how a build compresses everything but
    // one section.
    let scheme_of = |name: &[u8]| {
        let mut scheme = if name.starts_with(b".debug") {
            debug
        } else {
            bald_args::DebugCompress::None
        };
        for (pat, s) in rules {
            if pat.matches(name) {
                scheme = *s;
            }
        }
        scheme
    };
    let (all_jobs, spans) = build_jobs(files, layout, false, false);
    // Index the spans by output section so each candidate can find its jobs.
    let mut span_of: Vec<(u32, u32)> = vec![(0, 0); layout.outsecs.len()];
    for &(sec, start, len) in &spans {
        span_of[sec as usize] = (start, len);
    }
    // Output sections that receive SHF_MERGE fragments (`.debug_str`,
    // `.debug_line_str`, `.comment`): these have no copy jobs, so they need
    // the merge path below to assemble their bytes.
    let merge_targets: std::collections::HashSet<u32> =
        layout.merge.iter().map(|fm| fm.outsec).collect();
    let mut blobs: Vec<(u32, Vec<u8>)> = Vec::new();
    // Phase 1: assemble each candidate's relocated content and deflate it.
    // Purely an immutable read of `layout`.
    for (idx, osec) in layout.outsecs.iter().enumerate() {
        // Allocated sections are out: a loader reads them as they are, and
        // compressing one would be a section the program cannot use.
        if osec.flags & SHF_ALLOC != 0 || osec.is_nobits() {
            continue;
        }
        let scheme = scheme_of(osec.name);
        if scheme == bald_args::DebugCompress::None {
            continue;
        }
        let ch_type = if scheme == bald_args::DebugCompress::Zstd {
            ELFCOMPRESS_ZSTD
        } else {
            ELFCOMPRESS_ZLIB
        };
        let (jstart, jlen) = span_of[idx];
        let jobs = &all_jobs[jstart as usize..(jstart + jlen) as usize];
        let is_merge = merge_targets.contains(&(idx as u32));
        if jobs.is_empty() && !is_merge {
            continue; // no content
        }
        let mut scratch = vec![0u8; osec.size as usize];
        let mut ok = true;
        // Job-assembled sections (.debug_info, .debug_line, …): copy + relocate.
        for job in jobs {
            let rel = (job.out_off - osec.offset) as usize;
            let obj = &files[job.file as usize];
            let shndx = job.shndx as usize;
            let Ok(src) = obj.section_bytes(shndx) else {
                ok = false;
                break;
            };
            let dst = &mut scratch[rel..rel + job.size as usize];
            copy_bytes(dst, &layout.deletions.relaxed(job.file, shndx as u32, src));
            if apply_relocations(job, dst, obj, resolution, layout, src).is_err() {
                ok = false;
                break;
            }
        }
        // SHF_MERGE debug sections (.debug_str, .debug_line_str): the owning
        // occurrence of each deduplicated fragment writes its bytes (merge
        // strings carry no relocations), mirroring the writer's merge loop —
        // so the assembled buffer matches what `write` would have emitted.
        if ok && is_merge {
            for (&(fi, shndx), fm) in layout.merge_inputs.iter().zip(layout.merge.iter()) {
                if fm.outsec != idx as u32 || !fm.owns_fragments() {
                    continue;
                }
                let Ok(data) = files[fi as usize].section_bytes(shndx as usize) else {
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
        let stream = if scheme == bald_args::DebugCompress::Zstd {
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
        let osec = &mut layout.outsecs[i as usize];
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
/// `(outsec, start, len)` per non-empty group in ascending output-offset
/// order.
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
fn build_jobs(
    files: &[FileRef],
    layout: &Layout,
    record: bool,
    in_place_cursors: bool,
) -> (Vec<Job>, Vec<(u32, u32, u32)>) {
    let nsec = layout.outsecs.len();
    let record = record && bald_input::cache::enabled();
    #[derive(Clone, Copy)]
    struct StagedJob {
        shndx: u32,
        out_off: u32,
        size: u32,
        outsec: u32,
    }

    // Stage 1: per-file job lists (section order) + per-output-section counts.
    let per_file: Vec<(&'static [StagedJob], &'static [u32])> = files
        .par_iter()
        .enumerate()
        .map(|(file_idx, obj)| {
            // Most input sections do not become copy jobs. Leave the backing
            // table uninitialized and write the compact prefix once instead
            // of filling a slot per section before overwriting it.
            let out = bald_input::arena_slice_uninit::<StagedJob>(obj.sections.len());
            let counts = bald_input::arena_slice_zeroed::<u32>(nsec);
            let mut n = 0usize;
            let mut file_jobs: Vec<(u32, u64, u64)> = Vec::new();
            for (shndx, shdr) in obj.sections.iter().enumerate() {
                let p = &layout.placements[file_idx][shndx];
                if p.out_sec == DROPPED
                    || p.out_sec == EH_FRAME_SEC
                    || p.out_sec == MERGE_SEC
                    || shdr.sh_type == SHT_NOBITS
                    || shdr.sh_size == 0
                    // --icf: a folded placement aliases its representative's
                    // range; the representative's job writes the bytes.
                    || (!layout.icf_folded.is_empty()
                        && layout.icf_folded.contains(&(file_idx as u32, shndx as u32)))
                {
                    continue;
                }
                let osec = &layout.outsecs[p.out_sec as usize];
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
                    - layout.deletions.total(file_idx as u32, shndx as u32);
                out[n].write(StagedJob {
                    shndx: shndx as u32,
                    // The routed outputs are below 4 GiB. Preserve the
                    // general ELF case with a recompute sentinel instead of
                    // widening every one of a million ordinary records.
                    out_off: u32::try_from(out_off).unwrap_or(u32::MAX),
                    // Preserve support for enormous ELF sections without
                    // making every ordinary staged job carry eight-byte size.
                    // The sentinel is recomputed once during scatter.
                    size: u32::try_from(size).unwrap_or(u32::MAX),
                    outsec: p.out_sec,
                });
                counts[p.out_sec as usize] += 1;
                n += 1;
                if record {
                    file_jobs.push((shndx as u32, out_off, size));
                }
            }
            if record && !file_jobs.is_empty() {
                bald_input::cache::record_jobs(obj.name, file_jobs);
            }
            // SAFETY: slots 0..n were each initialized exactly once above;
            // slots n.. are never exposed.
            let out = unsafe { std::slice::from_raw_parts(out.as_ptr().cast::<StagedJob>(), n) };
            (out, &counts[..] as &'static [u32])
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
    let mut order: Vec<u32> = (0..nsec as u32)
        .filter(|&i| totals[i as usize] > 0)
        .collect();
    order.sort_unstable_by_key(|&i| layout.outsecs[i as usize].offset);
    let mut spans: Vec<(u32, u32, u32)> = Vec::with_capacity(order.len());
    // Per-outsec base slot; unreached sections keep 0 and are never scattered.
    let mut base = vec![0u32; nsec];
    let mut cursor = 0u32;
    for &i in &order {
        base[i as usize] = cursor;
        spans.push((i, cursor, totals[i as usize]));
        cursor += totals[i as usize];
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
    let mut jobs: Vec<Job> = Vec::with_capacity(total_jobs);
    struct JobsView(*mut Job);
    // SAFETY: writers touch disjoint slots (disjointness argued above).
    unsafe impl Sync for JobsView {}
    impl JobsView {
        // A method, not a field read: `view.0` inside the closure would
        // capture the raw pointer itself (2021 disjoint capture) and lose the
        // Sync wrapper.
        fn ptr(&self) -> *mut Job {
            self.0
        }
    }
    let view = JobsView(jobs.as_mut_ptr());
    struct StartsView(*mut u32);
    // SAFETY: each scatter worker mutates only its own `nsec`-element row.
    unsafe impl Sync for StartsView {}
    impl StartsView {
        fn ptr(&self) -> *mut u32 {
            self.0
        }
    }
    if in_place_cursors {
        let starts_view = StartsView(starts.as_mut_ptr());
        per_file.par_iter().enumerate().for_each(|(f, (list, _))| {
            // Reuse the prefix table as this file's mutable cursors. Copying
            // each row into a temporary Vec caused one allocation per object
            // just as the many-object write path was trying to start.
            let cur =
                unsafe { std::slice::from_raw_parts_mut(starts_view.ptr().add(f * nsec), nsec) };
            let ptr = view.ptr();
            for &staged in list.iter() {
                let sec = staged.outsec;
                let slot = cur[sec as usize];
                cur[sec as usize] += 1;
                let osec = &layout.outsecs[sec as usize];
                let out_off = if staged.out_off == u32::MAX {
                    let placement = &layout.placements[f][staged.shndx as usize];
                    osec.offset + placement.offset
                } else {
                    staged.out_off as u64
                };
                let size = if staged.size == u32::MAX {
                    files[f].section_geometry(staged.shndx as usize).0
                        - layout.deletions.total(f as u32, staged.shndx)
                } else {
                    staged.size as u64
                };
                let job = Job {
                    file: f as u32,
                    shndx: staged.shndx,
                    out_off,
                    size,
                    addr: osec.addr + out_off - osec.offset,
                };
                // SAFETY: `slot` is this file's next reserved slot for `sec`,
                // inside the section's span and inside the allocation.
                unsafe { ptr.add(slot as usize).write(job) };
            }
        });
    } else {
        per_file.par_iter().enumerate().for_each(|(f, (list, _))| {
            let mut cur: Vec<u32> = starts[f * nsec..(f + 1) * nsec].to_vec();
            let ptr = view.ptr();
            for &staged in list.iter() {
                let sec = staged.outsec;
                let slot = cur[sec as usize];
                cur[sec as usize] += 1;
                let osec = &layout.outsecs[sec as usize];
                let out_off = if staged.out_off == u32::MAX {
                    let placement = &layout.placements[f][staged.shndx as usize];
                    osec.offset + placement.offset
                } else {
                    staged.out_off as u64
                };
                let size = if staged.size == u32::MAX {
                    files[f].section_geometry(staged.shndx as usize).0
                        - layout.deletions.total(f as u32, staged.shndx)
                } else {
                    staged.size as u64
                };
                let job = Job {
                    file: f as u32,
                    shndx: staged.shndx,
                    out_off,
                    size,
                    addr: osec.addr + out_off - osec.offset,
                };
                // SAFETY: `slot` is this file's next reserved slot for `sec`,
                // inside the section's span and inside the allocation.
                unsafe { ptr.add(slot as usize).write(job) };
            }
        });
    }
    // SAFETY: every slot below total_jobs was written exactly once above.
    unsafe { jobs.set_len(total_jobs) };
    (jobs, spans)
}

fn align_up(v: u64, align: u64) -> u64 {
    (v + align - 1) & !(align - 1)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn binary_image_span_rejects_wrapped_lma() {
        assert_eq!(
            binary_image_span(&[(0x1000, 0, 4), (0x2000, 4, 8)]).unwrap(),
            (0x1000, 0x1008)
        );
        assert!(binary_image_span(&[(u64::MAX, 0, 2)]).is_err());
    }

    #[test]
    #[cfg(windows)]
    fn output_hard_link_is_replaced_without_truncating_its_peer() {
        use std::io::Write;

        let nonce = std::time::SystemTime::UNIX_EPOCH
            .elapsed()
            .unwrap()
            .as_nanos();
        let dir = std::env::temp_dir().join(format!(
            "bald-output-hardlink-{}-{nonce}",
            std::process::id()
        ));
        std::fs::create_dir(&dir).unwrap();
        let peer = dir.join("peer.exe");
        let output = dir.join("output.exe");
        std::fs::write(&peer, b"peer must survive").unwrap();
        std::fs::hard_link(&peer, &output).unwrap();

        let (mut file, reused) = open_output(&output).unwrap();
        assert!(!reused);
        file.write_all(b"new output").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&peer).unwrap(), b"peer must survive");
        assert_eq!(std::fs::read(&output).unwrap(), b"new output");

        for aside in take_deferred_unlinks() {
            drop(std::fs::remove_file(aside));
        }
        drop(std::fs::remove_file(output));
        drop(std::fs::remove_file(peer));
        drop(std::fs::remove_dir(dir));
    }

    #[test]
    fn streaming_write_shape_routes_by_size_and_merge_work() {
        assert!(streaming_write_shape(256 << 20, 0));
        assert!(streaming_write_shape(128 << 20, 60 << 20));
        assert!(!streaming_write_shape((128 << 20) - 1, 60 << 20));
        assert!(!streaming_write_shape(128 << 20, (60 << 20) - 1));
    }

    #[test]
    fn digest_chunk_aes_matches_scalar() {
        #[cfg(target_arch = "x86_64")]
        if std::arch::is_x86_feature_detected!("aes") {
            for &len in &[0, 1, 3, 4, 7, 31, 32, 33, 127, 1024, 1 << 20] {
                let data: Vec<u8> = (0..len)
                    .map(|i| (i as u8).wrapping_mul(37).wrapping_add(11))
                    .collect();
                for &ci in &[0, 1, 47, usize::MAX >> 4] {
                    // SAFETY: guarded by the runtime AES-NI test.
                    let vector = unsafe { digest_chunk_aes(ci, &data) };
                    assert_eq!(vector, digest_chunk_scalar(ci, &data));
                }
            }
        }
    }

    #[test]
    fn digest_partial_splice_matches_whole_file() {
        let len = DIGEST_CHUNK * 3 + 117;
        let data: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(53).wrapping_add((i >> 9) as u8))
            .collect();
        let all = digest_partials(&data, 0, data.len().div_ceil(DIGEST_CHUNK));
        let mut spliced = digest_partials(&data, 0, 1);
        spliced.extend(digest_partials(&data, 1, 3));
        spliced.extend(digest_partials(&data, 3, 4));
        assert_eq!(spliced, all);
        assert_eq!(digest_finish(&spliced, data.len()), build_id_digest(&data));
    }

    #[test]
    fn digest_unaligned_tail_splice_matches_whole_file() {
        let len = DIGEST_CHUNK * 4 + 117;
        let split = DIGEST_CHUNK * 2 + 193;
        let data: Vec<u8> = (0..len)
            .map(|i| (i as u8).wrapping_mul(71).wrapping_add((i >> 7) as u8))
            .collect();
        let boundary = split / DIGEST_CHUNK;
        let tail_chunk = split.div_ceil(DIGEST_CHUNK);
        let mut spliced = digest_partials(&data, 0, 1);
        spliced.extend(digest_partials(&data[..split], 1, boundary));
        spliced.extend(digest_partials(&data, boundary, tail_chunk));
        spliced.extend(digest_partials_from(
            &data[tail_chunk * DIGEST_CHUNK..],
            tail_chunk,
        ));
        let all = digest_partials(&data, 0, data.len().div_ceil(DIGEST_CHUNK));
        assert_eq!(spliced, all);
        assert_eq!(digest_finish(&spliced, data.len()), build_id_digest(&data));
    }
}
