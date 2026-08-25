//! Output writing with parallel copy, relocation, metadata, and hashing phases.

use anyhow::{Context, Result};
use memmap2::MmapMut;
use rayon::prelude::*;
#[cfg(target_os = "linux")]
use std::os::unix::io::AsRawFd;
use std::path::Path;

use bald_elf::*;
use bald_input_cache as cache;
use bald_input_types::FileRef;
use bald_layout_types::{Layout, shdr_size, sym_size};
use bald_output_apply::write_eh_frame;
pub use bald_output_build::compress_sections;
use bald_output_build::{align_up, build_jobs};
use bald_output_dyn::write_dynamic;
use bald_output_io::open_output;
pub use bald_output_io::{LayoutPrepopulate, take_deferred_unlinks};
#[cfg(all(test, target_arch = "x86_64"))]
use bald_output_patch::digest_chunk_aes;
pub use bald_output_patch::patch_output;
use bald_output_patch::{
    DIGEST_CHUNK, DigestPartial, build_id_digest, digest_chunk_partial, digest_finish,
    digest_partials, write_elf_headers,
};
#[cfg(test)]
use bald_output_patch::{digest_chunk_scalar, digest_partials_from};
use bald_resolve::Resolution;

pub use bald_output_debug_split as debug_split;
pub use bald_output_gdb_index as gdb_index;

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
        let from =
            usize::try_from(offset).context("raw image source offset exceeds address space")?;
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
        Ok::<_, anyhow::Error>(
            end.max(
                lma.checked_add(size)
                    .context("raw image LMA range overflows")?,
            ),
        )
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
    if cache::incremental_recording() && !strip {
        cache::record_symtab_base(symtab_off, layout.dynamic.is_some());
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
                cache::record_symtab_slots(files[fi].name, slots);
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
        && matches!(&layout.build_id, Some(bald_args_types::BuildId::Hash(_)))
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
    let content_side = || -> Result<()> {
        let (ptr, len) = content_view.raw_parts();
        // SAFETY: this arm owns input content and its padding ranges.
        let out = unsafe { std::slice::from_raw_parts_mut(ptr, len) };
        bald_output_content::write_content(
            bald_output_content::ContentRequest {
                files,
                resolution,
                layout,
                jobs: &jobs,
                spans: &spans,
                job_gaps: &job_gaps,
                reused,
                prepared_covers_output,
                retained_merge_bytes,
                ordered_chunk_bytes,
                early_digest_discard,
                boundary_chunk,
                early_partials: &early_partials,
                debug_blobs,
                dbg,
            },
            out,
        )
    };
    // Metadata half, into `tail` (offsets shifted down by `symtab_off`).
    let tail_side = || {
        bald_output_tail::write_tail(
            bald_output_tail::TailRequest {
                layout,
                local_chunks,
                global_syms,
                local_meta: &local_meta,
                global_meta: &global_meta,
                gchunk,
                strip,
                symtab_off,
                symtab_size,
                strtab_off,
                strtab_size,
                shstrtab_off,
                shoff,
                no_shdrs,
                shstrtab: &shstrtab,
                name_offsets: &name_offsets,
                symtab_name,
                strtab_name,
                shstrtab_name,
                first_global,
                hash_id,
                tail_chunk,
                streaming_write,
                giant_write,
                dbg,
            },
            tail,
        )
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
            Some(bald_args_types::BuildId::Hash(_)) => 1u8,
            Some(bald_args_types::BuildId::Hex(_)) => 2,
            None => 0,
        };
        let len = layout
            .build_id
            .as_ref()
            .map_or(0, |b| b.len().min(bald_layout_types::BUILD_ID_LEN));
        cache::record_build_id(desc as u64, len as u32, kind);
        match &layout.build_id {
            // An explicit id is emitted verbatim; a hash id is a content hash
            // of the finished output, truncated to the style's length.
            Some(bald_args_types::BuildId::Hex(bytes)) => {
                out[desc..desc + bytes.len()].copy_from_slice(bytes);
            }
            Some(bald_args_types::BuildId::Hash(n)) => {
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
