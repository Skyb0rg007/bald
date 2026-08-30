//! Output writing with parallel copy, relocation, metadata, and hashing phases.

use anyhow::{Context, Result};
use rayon::prelude::*;
use std::path::Path;

use bald_elf::{Arch, SHF_ALLOC};
use bald_elf_abi::Rel32;
use bald_input_cache_state as cache;
use bald_input_cache_types::SymbolSlot;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SymbolId, SymbolTableId};
use bald_layout_merge_types::{MergeWriteGroup, OutputSection, OutputSectionId};
use bald_layout_script_types::ScriptWrite;
use bald_layout_types::{Layout, OutputRelocationSection, SymtabPlan, shdr_size, sym_size};
use bald_output_apply_eh::{EhLayout, write_eh_frame};
use bald_output_apply_types::{Job, JobGap, JobSpan};
use bald_output_build::{DebugBlob, align_up};
use bald_output_dyn::{DynamicLayout, write_dynamic};
#[cfg(all(test, windows))]
use bald_output_io::open_output;
use bald_output_io::{LayoutPrepopulate, OutputTransaction};
#[cfg(all(test, target_arch = "x86_64"))]
use bald_output_patch::digest_chunk_aes;
use bald_output_patch::{
    DIGEST_CHUNK, DigestPartial, DynamicHeaderSections, ElfHeaderLayout, RelroSegment,
    build_id_digest, digest_chunk_partial, digest_finish, digest_partials, write_elf_headers,
};
#[cfg(test)]
use bald_output_patch::{digest_chunk_scalar, digest_partials_from};
use bald_output_prepare::{
    MapRequest, MappedOutput, OpenPlan, OpenPlanRequest, Population, map_output, open_and_plan,
};
use bald_resolve_types::Resolution;

/// Fresh, preallocated outputs above this size use the streaming write route
/// regardless of their retained merge shape.
const STREAM_WRITE_MIN_BYTES: u64 = 256 << 20;
const MID_STREAM_WRITE_MIN_BYTES: u64 = 128 << 20;
const MID_STREAM_MERGE_MIN_BYTES: u64 = 60 << 20;
pub const GIANT_WRITE_MIN_BYTES: u64 = 1 << 30;

fn elf_header_layout<'a>(layout: &'a Layout<'_>) -> ElfHeaderLayout<'a> {
    ElfHeaderLayout {
        arch: layout.target.arch,
        gnu_osabi: layout.target.gnu_osabi,
        pie: layout.image.pie,
        entry_addr: layout.image.entry_addr,
        e_flags: layout.target.e_flags,
        phnum: layout.image.phnum,
        spare_program_headers: layout.image.spare_program_headers,
        script_phdrs: layout.script.script_phdrs.as_deref(),
        dynamic: layout
            .dynamic
            .info
            .as_ref()
            .map(|dynamic| DynamicHeaderSections {
                interp: dynamic.layout.interp_sec,
                dynamic: dynamic.layout.dynamic_sec,
            }),
        base: layout.image.base,
        outsecs: &layout.sections.outsecs,
        segments: &layout.image.segments,
        load_align: layout.image.load_align,
        relro: (layout.dynamic.relro_size > 0).then_some(RelroSegment {
            offset: layout.dynamic.relro_offset,
            addr: layout.dynamic.relro_addr,
            size: layout.dynamic.relro_size,
        }),
        gnu_property_sec: layout
            .metadata
            .gnu_property
            .as_ref()
            .map(|metadata| metadata.section),
        note_segments: &layout.image.note_segs,
        eh_hdr_sec: layout.synthetic.eh_hdr_sec,
        tls: layout.synthetic.tls,
        stack_exec: layout.image.stack_exec,
        stack_size: layout.image.stack_size,
    }
}

#[inline]
fn retained_merge_output_bytes(groups: &[MergeWriteGroup]) -> u64 {
    groups.iter().fold(0u64, |bytes, group| {
        let (first, last) = group.first_and_last();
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
pub fn streaming_write_route(
    file_data_end: u64,
    merge_writes: &[MergeWriteGroup],
    prepared_output: bool,
) -> bool {
    cfg!(target_os = "linux")
        && prepared_output
        && streaming_write_shape(file_data_end, retained_merge_output_bytes(merge_writes))
}

/// Rewrite the finished ELF as the raw loadable image: every allocated
/// section with contents, at its LOAD address, from the lowest to the
/// highest — the bytes a flash programmer takes, and what `objcopy -O
/// binary` extracts from the ELF. NOBITS sections leave holes of zero, as
/// they do in memory.
pub fn write_binary_image(path: &Path, outsecs: &[OutputSection]) -> Result<()> {
    let mut parts: Vec<(u64, u64, u64)> = outsecs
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
pub struct WriteRequest<'a, 'link> {
    pub storage: &'link LinkStorage,
    pub output_transaction: &'a OutputTransaction,
    pub cache: cache::CacheRecorder<'link>,
    pub path: &'a Path,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a Layout<'link>,
    pub strip_all: bool,
    pub dynamic_linker: &'a str,
    /// Pre-compressed `.debug_*` section blobs (Chdr + zlib stream), keyed by
    /// output-section index. Empty unless --compress-debug-sections=zlib. The
    /// matching sections carry SHF_COMPRESSED in `layout` (sized to the blob),
    /// and `build_jobs` skips them, so nothing else writes those bytes.
    pub debug_blobs: &'a [DebugBlob],
    pub prepared_output: Option<LayoutPrepopulate>,
}

struct SectionNames {
    bytes: Vec<u8>,
    offsets: Vec<u32>,
    symtab: u32,
    strtab: u32,
    shstrtab: u32,
}

fn section_names(outsecs: &[OutputSection], order: &[OutputSectionId]) -> SectionNames {
    let mut bytes = vec![0];
    let mut offsets = Vec::with_capacity(outsecs.len());
    for &i in order {
        let section = &outsecs[i.index()];
        offsets.push(bytes.len() as u32);
        bytes.extend_from_slice(&section.name);
        bytes.push(0);
    }
    let symtab = bytes.len() as u32;
    bytes.extend_from_slice(b".symtab\0");
    let strtab = bytes.len() as u32;
    bytes.extend_from_slice(b".strtab\0");
    let shstrtab = bytes.len() as u32;
    bytes.extend_from_slice(b".shstrtab\0");
    SectionNames {
        bytes,
        offsets,
        symtab,
        strtab,
        shstrtab,
    }
}

struct SymbolMetadata {
    n_locals: usize,
    local_bytes: Vec<usize>,
    global_chunk: usize,
    global_bytes: Vec<usize>,
}

fn symbol_metadata(symtab: &SymtabPlan<'_>) -> SymbolMetadata {
    let n_locals = symtab.local_chunks.iter().map(|chunk| chunk.len()).sum();
    let local_bytes = symtab
        .local_chunks
        .par_iter()
        .map(|chunk| chunk.iter().map(|(_, name)| name.len() + 1).sum())
        .collect();
    // Two chunks per worker hide name-length and page-fault skew on
    // export-heavy DSOs; ordinary links retain the 16-way floor.
    let chunks = (rayon::current_num_threads() * 2).clamp(16, 64);
    let global_chunk = (symtab.global_syms.len() / chunks).max(1024);
    let global_bytes = symtab
        .global_syms
        .par_chunks(global_chunk)
        .map(|chunk| chunk.iter().map(|(_, name)| name.len() + 1).sum())
        .collect();
    SymbolMetadata {
        n_locals,
        local_bytes,
        global_chunk,
        global_bytes,
    }
}

struct ParallelWriteInputs<'a, 'link> {
    cache: cache::CacheRecorder<'link>,
    files: &'a [FileRef<'link>],
    resolution: &'a Resolution<'link>,
    layout: &'a Layout<'link>,
    interp_path: &'a str,
}

struct ContentWritePlan<'a> {
    jobs: &'a [Job],
    spans: &'a [JobSpan],
    job_gaps: &'a [JobGap],
    debug_blobs: &'a [DebugBlob],
}

struct TailWritePlan<'a, 'link> {
    symbols: bald_output_tail::SymbolTablePlan<'a, 'link>,
    sections: bald_output_tail::SectionHeaderPlan<'a>,
    shnum: u64,
}

#[derive(Clone, Copy)]
struct ParallelWriteMode {
    reused: bool,
    prepared_covers_output: bool,
    retained_merge_bytes: u64,
    ordered_chunk_bytes: Option<usize>,
    streaming_write: bool,
    giant_write: bool,
}

struct ParallelWriteRequest<'a, 'link> {
    out: &'a mut [u8],
    inputs: ParallelWriteInputs<'a, 'link>,
    content: ContentWritePlan<'a>,
    tail: TailWritePlan<'a, 'link>,
    mode: ParallelWriteMode,
    population: Population,
}

struct ParallelWriteResult {
    content_partials: Option<Vec<DigestPartial>>,
    tail_partials: Option<Vec<DigestPartial>>,
    boundary_chunk: usize,
    tail_chunk: usize,
    hash_id: bool,
}

fn write_parallel(request: ParallelWriteRequest<'_, '_>) -> Result<ParallelWriteResult> {
    let ParallelWriteRequest {
        out,
        inputs:
            ParallelWriteInputs {
                cache,
                files,
                resolution,
                layout,
                interp_path,
            },
        content: content_plan,
        tail: tail_plan,
        mode,
        population,
    } = request;
    let symtab_off = tail_plan.symbols.symtab_off;
    let shoff = tail_plan.sections.shoff;
    let shnum = tail_plan.shnum;
    let (content, tail) = out.split_at_mut(symtab_off as usize);
    let boundary_chunk = symtab_off as usize / DIGEST_CHUNK;
    let hash_id = boundary_chunk > 1
        && layout
            .metadata
            .build_id
            .as_ref()
            .is_some_and(|metadata| matches!(&metadata.value, bald_args_elf::BuildId::Hash(_)))
        && rayon::current_num_threads() >= 8;
    let tail_chunk = (symtab_off as usize).div_ceil(DIGEST_CHUNK);
    let early_digest_discard = hash_id && mode.streaming_write;
    let early_partials: Vec<std::sync::Mutex<Option<DigestPartial>>> = if early_digest_discard {
        (0..boundary_chunk)
            .map(|_| std::sync::Mutex::new(None))
            .collect()
    } else {
        Vec::new()
    };

    let content_view = bald_parallel_write::SharedMut::new(content);
    let dyn_eh_side = || -> Result<()> {
        // SAFETY: this arm writes only synthetic dynamic and EH sections.
        let out = unsafe { content_view.as_mut_slice() };
        write_dynamic(
            cache,
            out,
            files,
            resolution,
            DynamicLayout {
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                order: &layout.sections.order,
                placements: &layout.sections.placements,
                merge: &layout.sections.merge,
                got: &layout.synthetic.got,
                got_addr: layout.synthetic.got_addr,
                iplt_resolvers: &layout.synthetic.iplt_resolvers,
                ifunc_sections: layout.synthetic.ifunc_sections,
                abs64_sites: &layout.relocations.abs64_sites,
                global_flags: &layout.relocations.global_flags,
                values: &layout.symbols.values,
                tls_vaddr: layout.synthetic.tls.map(|tls| tls.vaddr).unwrap_or(0),
                pie: layout.image.pie,
                shared: layout.dynamic.shared,
                gnu_unique: layout.dynamic.gnu_unique,
                android_relr_tags: layout.dynamic.android_relr_tags,
                dynamic: layout.dynamic.info.as_ref(),
            },
            interp_path,
        )?;
        write_eh_frame(
            cache,
            out,
            files,
            EhLayout {
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                eh_sec: layout.synthetic.eh_sec,
                eh_hdr_sec: layout.synthetic.eh_hdr_sec,
                eh: &layout.synthetic.eh,
                values: &layout.symbols.values,
            },
        )
    };
    let content_side = || -> Result<()> {
        // SAFETY: this arm owns input content and its padding ranges.
        let out = unsafe { content_view.as_mut_slice() };
        bald_output_content::write_content(
            bald_output_content::ContentRequest {
                copy: bald_output_content::CopyRequest {
                    inputs: bald_output_content::CopyInputs {
                        cache,
                        files,
                        resolution,
                        layout: bald_output_content::ContentLayout::from_layout(layout),
                    },
                    plan: bald_output_content::CopyPlan {
                        jobs: content_plan.jobs,
                        spans: content_plan.spans,
                        job_gaps: content_plan.job_gaps,
                        ordered_chunk_bytes: mode.ordered_chunk_bytes,
                    },
                    mode: bald_output_content::CopyMode {
                        reused: mode.reused,
                        prepared_covers_output: mode.prepared_covers_output,
                        retained_merge_bytes: mode.retained_merge_bytes,
                    },
                    early_digest: early_digest_discard.then_some(
                        bald_output_content::EarlyDigest {
                            boundary_chunk,
                            early_partials: &early_partials,
                        },
                    ),
                },
                debug_blobs: content_plan.debug_blobs,
            },
            out,
        )
    };
    let tail_side = || {
        bald_output_tail::write_tail(
            bald_output_tail::TailRequest {
                layout: bald_output_tail::TailLayout {
                    arch: layout.target.arch,
                    outsecs: &layout.sections.outsecs,
                    order: &layout.sections.order,
                    emit_relocs: &layout.relocations.emit_relocs,
                    link_order_targets: &layout.sections.link_order_targets,
                    verneed_count: layout
                        .dynamic
                        .info
                        .as_ref()
                        .map_or(0, |dynamic| dynamic.metadata.verneeds.len()),
                    verdef_count: layout
                        .dynamic
                        .info
                        .as_ref()
                        .map_or(0, |dynamic| dynamic.metadata.verdefs.len()),
                },
                symbols: tail_plan.symbols,
                sections: tail_plan.sections,
                mode: bald_output_tail::TailMode {
                    hash_id,
                    tail_chunk,
                    streaming_write: mode.streaming_write,
                    giant_write: mode.giant_write,
                },
            },
            tail,
        )
    };
    let ((content_res, dyn_eh_res, content_partials), tail_partials) = rayon::join(
        || {
            let (mut content_res, dyn_eh_res) = rayon::join(content_side, dyn_eh_side);
            // SAFETY: the tail arm writes only at or past `symtab_off`.
            let content = unsafe { content_view.as_mut_slice() };
            if hash_id
                && let Err(error) =
                    write_elf_headers(content, elf_header_layout(layout), shoff, shnum)
            {
                content_res = Err(error);
            }
            let partials = (hash_id && content_res.is_ok() && dyn_eh_res.is_ok()).then(|| {
                if early_digest_discard {
                    (0..boundary_chunk)
                        .into_par_iter()
                        .map(|chunk| {
                            early_partials[chunk]
                                .lock()
                                .unwrap_or_else(|poisoned| poisoned.into_inner())
                                .take()
                                .unwrap_or_else(|| {
                                    let start = chunk * DIGEST_CHUNK;
                                    let bytes = &content[start..start + DIGEST_CHUNK];
                                    let partial = digest_chunk_partial(chunk, bytes);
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
                }
            });
            (content_res, dyn_eh_res, partials)
        },
        tail_side,
    );
    population.stop()?;
    content_res?;
    dyn_eh_res?;
    let tail_partials = tail_partials?;
    Ok(ParallelWriteResult {
        content_partials,
        tail_partials,
        boundary_chunk,
        tail_chunk,
        hash_id,
    })
}

fn write_auxiliary_content(
    out: &mut [u8],
    arch: Arch,
    outsecs: &[OutputSection],
    emit_relocs: &[OutputRelocationSection],
    script_writes: &[ScriptWrite],
) -> Result<()> {
    for relocations in emit_relocs {
        let section = &outsecs[relocations.section.index()];
        let start = section.offset as usize;
        let narrowed: Vec<Rel32>;
        let bytes: &[u8] = if arch.is_32bit() {
            narrowed = relocations
                .entries
                .iter()
                .map(Rel32::try_from)
                .collect::<std::result::Result<_, _>>()?;
            bytemuck::cast_slice(&narrowed)
        } else {
            bytemuck::cast_slice(&relocations.entries)
        };
        if start + bytes.len() <= out.len() {
            out[start..start + bytes.len()].copy_from_slice(bytes);
        }
    }

    for write in script_writes {
        let section = &outsecs[write.out_sec.index()];
        if section.is_nobits() || write.plen == 0 {
            continue;
        }
        let start = (section.offset + write.offset) as usize;
        let end = start + write.len as usize;
        if end > out.len() {
            continue;
        }
        let pattern = &write.pattern[..write.plen as usize];
        for (i, byte) in out[start..end].iter_mut().enumerate() {
            *byte = pattern[i % pattern.len()];
        }
    }
    Ok(())
}

struct BuildIdRequest<'a, 'link> {
    cache: cache::CacheRecorder<'link>,
    out: &'a mut [u8],
    descriptor: Option<usize>,
    build_id: Option<&'a bald_args_elf::BuildId>,
    content_partials: &'a Option<Vec<DigestPartial>>,
    tail_partials: &'a Option<Vec<DigestPartial>>,
    boundary_chunk: usize,
    tail_chunk: usize,
}

fn write_build_id(request: BuildIdRequest<'_, '_>) {
    let BuildIdRequest {
        cache,
        out,
        descriptor,
        build_id,
        content_partials,
        tail_partials,
        boundary_chunk,
        tail_chunk,
    } = request;
    assert_eq!(
        descriptor.is_some(),
        build_id.is_some(),
        "build-ID layout must pair its section with its descriptor"
    );
    let Some((descriptor, build_id)) = descriptor.zip(build_id) else {
        return;
    };
    let kind = match build_id {
        bald_args_elf::BuildId::Hash(_) => cache::BuildIdKind::Hash,
        bald_args_elf::BuildId::Hex(_) => cache::BuildIdKind::Hex,
    };
    let len = build_id.len().min(bald_layout_types::BUILD_ID_LEN);
    cache::record_build_id(
        cache,
        cache::BuildIdRecord::new(descriptor as u64, len as u32, kind),
    );
    match build_id {
        bald_args_elf::BuildId::Hex(bytes) => {
            out[descriptor..descriptor + bytes.len()].copy_from_slice(bytes);
        }
        bald_args_elf::BuildId::Hash(len) => {
            let chunks = out.len().div_ceil(DIGEST_CHUNK);
            let digest = match (content_partials, tail_partials) {
                (Some(content), Some(tail)) => {
                    let mut partials = Vec::with_capacity(chunks);
                    partials.extend_from_slice(content);
                    partials.extend(digest_partials(out, boundary_chunk, tail_chunk));
                    partials.extend_from_slice(tail);
                    debug_assert_eq!(partials.len(), chunks);
                    digest_finish(&partials, out.len())
                }
                _ => build_id_digest(out),
            };
            let len = (*len).min(bald_layout_types::BUILD_ID_LEN);
            out[descriptor..descriptor + len].copy_from_slice(&digest[..len]);
        }
    }
}

fn discard_output_pages(_out: &mut [u8], _streaming_write: bool) -> bool {
    #[cfg(target_os = "linux")]
    if _out.len() >= 8 << 20 && rayon::current_num_threads() >= 8 && !_streaming_write {
        let page = unsafe { libc::sysconf(libc::_SC_PAGESIZE) };
        if page > 0 {
            let page = page as usize;
            let base = _out.as_mut_ptr() as usize;
            let len = _out.len();
            let pages = len.div_ceil(page);
            let parts = rayon::current_num_threads().min(pages);
            (0..parts).into_par_iter().for_each(|i| {
                let start = pages * i / parts * page;
                let end = (pages * (i + 1) / parts * page).min(len);
                if end > start {
                    unsafe {
                        libc::madvise(
                            (base + start) as *mut libc::c_void,
                            end - start,
                            libc::MADV_DONTNEED,
                        );
                    }
                }
            });
            return true;
        }
    }
    false
}

pub fn write(request: WriteRequest<'_, '_>) -> Result<()> {
    let WriteRequest {
        output_transaction,
        storage,
        cache,
        path,
        files,
        resolution,
        layout,
        strip_all: strip,
        dynamic_linker: interp_path,
        debug_blobs,
        prepared_output,
    } = request;
    let retained_merge_bytes = retained_merge_output_bytes(&layout.sections.merge_writes);
    let streaming_write = cfg!(target_os = "linux")
        && prepared_output.is_some()
        && streaming_write_shape(layout.image.file_data_end, retained_merge_bytes);
    let giant_write = streaming_write && layout.image.file_data_end >= GIANT_WRITE_MIN_BYTES;
    // Moderate outputs need enough pieces to expose skew between output
    // sections. Giant links already produce hundreds of pieces at 8 MiB;
    // making them smaller only adds scheduling and page-cache contention.
    let ordered_chunk_bytes =
        streaming_write.then_some(if giant_write { 8 << 20 } else { 4 << 20 });
    let SectionNames {
        bytes: shstrtab,
        offsets: name_offsets,
        symtab: symtab_name,
        strtab: strtab_name,
        shstrtab: shstrtab_name,
    } = section_names(&layout.sections.outsecs, &layout.sections.order);

    let bald_layout_types::SymtabPlan {
        local_chunks,
        global_syms,
        local_idxs,
        global_origins,
    } = &layout.symbols.symtab;

    // Independent startup jobs share one join: the small name-byte reduction
    // over layout's already-gathered symbols and output-file open/rename-aside.
    // A reused inode also builds its ordered copy jobs here (gap restoration
    // needs them before mmap writers); a fresh inode defers the scan into
    // copy+relocate below.
    // Only set_len/mmap need the symbol sizes, so they wait below.
    let (metadata, open_plan) = rayon::join(
        || symbol_metadata(&layout.symbols.symtab),
        move || {
            open_and_plan(OpenPlanRequest {
                output_transaction,
                storage,
                cache,
                path,
                files,
                job_layout: bald_output_build::JobLayout {
                    outsecs: &layout.sections.outsecs,
                    placements: &layout.sections.placements,
                    icf_folded: &layout.sections.icf_folded,
                    deletions: &layout.relocations.deletions,
                },
                file_data_end: layout.image.file_data_end,
                prepared_output,
                ordered_chunk_bytes,
                streaming_write,
                giant_write,
            })
        },
    );
    let SymbolMetadata {
        n_locals,
        local_bytes: local_meta,
        global_chunk: gchunk,
        global_bytes: global_meta,
    } = metadata;
    let OpenPlan {
        output,
        jobs,
        spans,
        job_gaps,
        upfront,
    } = open_plan?;
    let bald_output_prepare::OpenedOutput {
        file,
        reused,
        prepared_map,
    } = output?;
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
            (1 + n_locals as u64 + global_syms.len() as u64) * sym_size(layout.target.arch),
            (1 + names) as u64,
            (1 + n_locals) as u32,
        )
    };

    let symtab_off = align_up(layout.image.file_data_end, 8);
    // Patch support (--incremental): record where each input symbol's
    // output symtab entry lives, so a size-drift patch can repair st_size
    // in place. Only standalone objects with cache records keep theirs.
    if cache::incremental_enabled(cache.read()) && !strip {
        cache::record_symtab_base(cache, symtab_off);
        let mut per_file: Vec<Vec<SymbolSlot<SymbolTableId>>> = vec![Vec::new(); files.len()];
        let mut entry = 1u32;
        for (fi, idxs) in local_idxs.iter().enumerate() {
            for (k, &in_idx) in idxs.iter().enumerate() {
                per_file[fi].push(SymbolSlot::new(
                    SymbolId::from_u32(in_idx),
                    SymbolTableId::from_u32(entry + k as u32),
                ));
            }
            entry += local_chunks[fi].len() as u32;
        }
        for (k, origin) in global_origins.iter().enumerate() {
            if let Some(origin) = origin {
                per_file[origin.file.index()].push(SymbolSlot::new(
                    origin.sym,
                    SymbolTableId::from_u32(entry + k as u32),
                ));
            }
        }
        for (fi, slots) in per_file.into_iter().enumerate() {
            if !slots.is_empty() {
                cache::record_symtab_slots(cache, files[fi].cache_record, slots);
            }
        }
    }
    let strtab_off = symtab_off + symtab_size;
    let shstrtab_off = strtab_off + strtab_size;
    // -z nosectionheader asked for an image with nothing after its last
    // section: no header table, and (since nothing could name them without
    // one) no `.shstrtab` either. `strip` is implied with it, so the symbol
    // tables are already gone and the file ends where the data does.
    let no_shdrs = layout.image.no_section_headers;
    let (shoff, shnum) = if no_shdrs {
        (0, 0)
    } else {
        (
            align_up(shstrtab_off + shstrtab.len() as u64, 8),
            layout.sections.order.len() as u64 + 4,
        )
    };
    let total_size = if no_shdrs {
        symtab_off
    } else {
        shoff + shnum * shdr_size(layout.target.arch)
    };

    file.set_len(total_size)?;
    let MappedOutput {
        mut map,
        prepared_covers_output,
        population,
    } = map_output(MapRequest {
        path,
        file: &file,
        prepared_map,
        total_size,
        symtab_off,
        reused,
        streaming_write,
        upfront: &upfront,
    })?;
    let out: &mut [u8] = &mut map[..total_size as usize];

    let ParallelWriteResult {
        content_partials,
        tail_partials,
        boundary_chunk,
        tail_chunk,
        hash_id,
    } = write_parallel(ParallelWriteRequest {
        out,
        inputs: ParallelWriteInputs {
            cache,
            files,
            resolution,
            layout,
            interp_path,
        },
        content: ContentWritePlan {
            jobs: &jobs,
            spans: &spans,
            job_gaps: &job_gaps,
            debug_blobs,
        },
        tail: TailWritePlan {
            symbols: bald_output_tail::SymbolTablePlan {
                local_chunks: &layout.symbols.symtab.local_chunks,
                global_syms: &layout.symbols.symtab.global_syms,
                local_meta: &local_meta,
                global_meta: &global_meta,
                gchunk,
                strip,
                symtab_off,
                symtab_size,
                strtab_off,
                strtab_size,
                first_global,
            },
            sections: bald_output_tail::SectionHeaderPlan {
                shstrtab_off,
                shoff,
                no_shdrs,
                shstrtab: &shstrtab,
                name_offsets: &name_offsets,
                symtab_name,
                strtab_name,
                shstrtab_name,
            },
            shnum,
        },
        mode: ParallelWriteMode {
            reused,
            prepared_covers_output,
            retained_merge_bytes,
            ordered_chunk_bytes,
            streaming_write,
            giant_write,
        },
        population,
    })?;

    write_auxiliary_content(
        out,
        layout.target.arch,
        &layout.sections.outsecs,
        &layout.relocations.emit_relocs,
        &layout.script.script_writes,
    )?;

    if !hash_id {
        write_elf_headers(out, elf_header_layout(layout), shoff, shnum)?;
    }

    // The descriptor is the final write because hash IDs cover everything
    // else in the finished output.
    write_build_id(BuildIdRequest {
        cache,
        out,
        descriptor: layout
            .metadata
            .build_id
            .as_ref()
            .map(|metadata| layout.sections.outsecs[metadata.section.index()].offset as usize + 16),
        build_id: layout
            .metadata
            .build_id
            .as_ref()
            .map(|metadata| &metadata.value),
        content_partials: &content_partials,
        tail_partials: &tail_partials,
        boundary_chunk,
        tail_chunk,
    });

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
    discard_output_pages(out, streaming_write);
    drop(map);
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

        let output_transaction = OutputTransaction::default();
        let (mut file, reused) = open_output(&output, &output_transaction).unwrap();
        assert!(!reused);
        file.write_all(b"new output").unwrap();
        drop(file);
        assert_eq!(std::fs::read(&peer).unwrap(), b"peer must survive");
        assert_eq!(std::fs::read(&output).unwrap(), b"new output");

        output_transaction.commit();
        for aside in output_transaction.take_superseded() {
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
