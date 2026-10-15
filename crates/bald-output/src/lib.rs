//! Output writing with parallel copy, relocation, metadata, and hashing phases.

use anyhow::Result;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_error::{ErrorKind, ResultExt as _};
use bald_input_cache_io::output_digest::{OutputDigests, needed};
use bald_input_cache_state as cache;
use bald_input_cache_types::SymbolSlot;
use bald_input_storage::LinkStorage;
use bald_input_types::{FileRef, SymbolId, SymbolTableId};
use bald_layout_merge_types::MergeWritePlan;
use bald_layout_placement::{shdr_size, sym_size};
use bald_layout_types::{Layout, SymtabPlan};
use bald_output_apply_eh::{EhLayout, write_eh_frame};
use bald_output_apply_types::{Job, JobGap, JobSpan};
use bald_output_build::DebugBlob;
use bald_output_digest::{
    DIGEST_CHUNK, DIGEST_LEN, DigestPartial, build_id_digest, digest_chunk_partial, digest_finish,
    digest_partials, digest_rewritten,
};
use bald_output_dyn::{DynamicLayout, write_dynamic};
use bald_output_image_edits::ImageEdits;
use bald_output_io::OutputTransaction;
use bald_output_patch::{DynamicHeaderSections, ElfHeaderLayout, RelroSegment, write_elf_headers};
use bald_output_policy::output::{PRODUCTION as OUTPUT_POLICY, StreamingWriteRoute};
use bald_output_prepare::{
    MapRequest, MappedOutput, OpenPlan, OpenPlanRequest, Population, map_output, open_and_plan,
    retained_merge_output_bytes, section_file_bytes,
};
use bald_output_prepopulate::LayoutPrepopulate;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use std::path::Path;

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
                interp: dynamic.layout.interp_phdr,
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
            .map(|metadata| metadata.section)
            .filter(|section| {
                layout.sections.order.contains(section)
                    && layout.sections.outsecs[section.index()].flags & bald_elf_types::SHF_ALLOC
                        != 0
            }),
        note_segments: &layout.image.note_segs,
        eh_hdr_sec: layout.synthetic.eh_hdr_sec,
        sframe_sec: layout.metadata.sframe.as_ref().map(|sframe| sframe.section),
        tls: layout.synthetic.tls,
        stack_exec: layout.image.stack_exec,
        stack_size: layout.image.stack_size,
    }
}

#[inline]
fn streaming_route(
    prepared_output: bool,
    file_data_end: u64,
    retained_merge_bytes: u64,
) -> Option<StreamingWriteRoute> {
    cfg!(target_os = "linux")
        .then(|| {
            OUTPUT_POLICY.streaming_write(prepared_output, file_data_end, retained_merge_bytes)
        })
        .flatten()
}

/// Whether the finished layout has enough output-ordered copy and merge work
/// to repay a dedicated streaming write pool.
pub fn streaming_write_workers(
    file_data_end: u64,
    merge_writes: &MergeWritePlan<'_>,
    prepared_output: bool,
) -> Option<usize> {
    streaming_route(
        prepared_output,
        file_data_end,
        retained_merge_output_bytes(merge_writes.groups()),
    )
    .map(|route| route.workers)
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
    pub image_edits: ImageEdits,
    /// `--[no-]apply-dynamic-relocs`: whether a RELA dynamic relocation's
    /// place also holds the value the loader will put there.
    pub apply_dynamic_relocs: bool,
    pub dynamic_linker: &'a str,
    /// Pre-compressed `.debug_*` section blobs (Chdr + zlib stream), keyed by
    /// output-section index. Empty unless --compress-debug-sections=zlib. The
    /// matching sections carry SHF_COMPRESSED in `layout` (sized to the blob),
    /// and `build_jobs` skips them, so nothing else writes those bytes.
    pub debug_blobs: &'a [DebugBlob],
    pub prepared_output: Option<LayoutPrepopulate>,
    /// A post-link step rewrites the ELF tail and sets the final length.
    pub tail_follows: bool,
    /// Receives a hashed build ID's state when `tail_follows`.
    pub retained_build_id: Option<&'a std::sync::OnceLock<bald_output_patch::RetainedBuildId>>,
    /// Nothing rewrites the output after this (no raw `--oformat` image, no
    /// debug post-processing), so the cache may take its digest from the
    /// bytes written here where it needs one.
    pub final_bytes: bool,
    /// Leave the output open for the exiting process to close, after the
    /// fork parent is released: macOS writes back the mapping's dirty pages
    /// when the descriptor closes.
    pub defer_close: bool,
}

struct SymbolMetadata {
    n_locals: usize,
    local_bytes: Vec<usize>,
    global_chunk: usize,
    global_bytes: Vec<usize>,
}

fn symbol_metadata(symtab: &SymtabPlan<'_>, serial: bool) -> SymbolMetadata {
    let n_locals = symtab.local_chunks.iter().map(|chunk| chunk.len()).sum();
    let local_size = |chunk: &bald_layout_types::SymChunk<'_>| {
        chunk.iter().map(|(_, name)| name.len() + 1).sum()
    };
    let local_bytes = if serial {
        symtab.local_chunks.iter().map(local_size).collect()
    } else {
        symtab.local_chunks.par_iter().map(local_size).collect()
    };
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
    image_edits: ImageEdits,
    apply_dynamic_relocs: bool,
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
                image_edits,
                apply_dynamic_relocs,
            },
        content: content_plan,
        tail: tail_plan,
        mode,
        population,
    } = request;
    let serial = rayon::current_num_threads() == 1;
    let symtab_off = tail_plan.symbols.symtab_off;
    let shoff = tail_plan.sections.shoff;
    let shnum = tail_plan.shnum;
    let (content, tail) = out.split_at_mut(symtab_off as usize);
    let boundary_chunk = symtab_off as usize / DIGEST_CHUNK;
    let hash_id = boundary_chunk > 1
        && layout.metadata.build_id.as_ref().is_some_and(|metadata| {
            matches!(&metadata.value, bald_args_elf::BuildId::Hash(n)
                if *n <= bald_layout_types::BUILD_ID_LEN)
                && !layout.sections.outsecs[metadata.section.index()].is_nobits()
        })
        && rayon::current_num_threads() >= 8
        && !layout.target.arch.big_endian();
    let tail_chunk = (symtab_off as usize).div_ceil(DIGEST_CHUNK);
    // Image edits change bytes after the copy, so those bytes digest
    // afterwards. Code is digested last anyway: an edit of code alone keeps
    // the streaming digest of everything else.
    let early_digest_discard = hash_id && mode.streaming_write && !image_edits.outside_code();
    let early_partials: Vec<std::sync::Mutex<Option<DigestPartial>>> = if early_digest_discard {
        (0..boundary_chunk)
            .map(|_| std::sync::Mutex::new(None))
            .collect()
    } else {
        Vec::new()
    };

    let content_view = bald_parallel_write::SharedMut::new(content);
    let dyn_eh_side = || -> Result<bald_output_plt::RelAddends> {
        // SAFETY: this arm writes only synthetic dynamic and EH sections.
        let out = unsafe { content_view.as_mut_slice() };
        let addends = write_dynamic(
            cache,
            out,
            files,
            resolution,
            DynamicLayout {
                common_sec: layout.sections.common_sec,
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                order: &layout.sections.order,
                placements: &layout.sections.placements,
                merge: &layout.sections.merge,
                got: &layout.synthetic.got,
                got_addr: layout.synthetic.got_addr,
                ifuncs: (&layout.synthetic.iplt, &layout.synthetic.iplt_resolvers),
                ifunc_sections: layout.synthetic.ifunc_sections,
                abs64_sites: &layout.relocations.abs64_sites,
                global_flags: &layout.relocations.global_flags,
                values: &layout.symbols.values,
                tls_vaddr: layout.synthetic.tls.map(|tls| tls.vaddr).unwrap_or(0),
                pie: layout.image.pie,
                shared: layout.dynamic.shared,
                gnu_unique: layout.dynamic.gnu_unique,
                android_relr_tags: layout.dynamic.android_relr_tags,
                mark_plt: layout.dynamic.mark_plt,
                dynamic: layout.dynamic.info.as_ref(),
                deletions: &layout.relocations.deletions,
                relr: layout.relocations.relr.as_deref(),
            },
            interp_path,
        )?;
        write_eh_frame(cache, out, files, EhLayout::new(layout, resolution))?;
        Ok(addends)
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
                        layout: bald_output_content::ContentLayout::from_layout(
                            layout,
                            files,
                            apply_dynamic_relocs,
                        ),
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
                    prepared_covers_output: mode.prepared_covers_output,
                },
            },
            tail,
        )
    };
    let ((content_res, dyn_eh_res, content_partials), tail_partials) = bald_join::join(
        serial,
        || {
            // What the image edits learn from the inputs overlaps the copy.
            let ((mut content_res, dyn_eh_res), prepared) = if image_edits.any() {
                bald_join::join(
                    serial,
                    || bald_join::join(serial, content_side, dyn_eh_side),
                    || Some(image_edits.prepare(files, resolution, layout)),
                )
            } else {
                (bald_join::join(serial, content_side, dyn_eh_side), None)
            };
            // SAFETY: the tail arm writes only at or past `symtab_off`.
            let content = unsafe { content_view.as_mut_slice() };
            // REL addends go in places the copy and GOT writers also fill:
            // store them now, after both, so one write lands last.
            let dyn_eh_res = dyn_eh_res.map(|addends| addends.apply(content, layout.target.arch));
            if let Some(prepared) = prepared
                && content_res.is_ok()
                && dyn_eh_res.is_ok()
            {
                content_res = image_edits.apply(content, files, resolution, layout, &prepared);
                let redo = image_edits
                    .redigest(layout)
                    .filter(|_| early_digest_discard);
                for chunk in redo.map_or(0..0, |r| {
                    r.start / DIGEST_CHUNK..r.end.div_ceil(DIGEST_CHUNK)
                }) {
                    if let Some(partial) = early_partials.get(chunk) {
                        *partial
                            .lock()
                            .unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                    }
                }
            }
            // Script data, fills and --emit-relocs tables go in after the
            // copy and before the digest, which covers them like any byte.
            if content_res.is_ok() && dyn_eh_res.is_ok() {
                content_res = bald_output_synthetic::write_auxiliary(
                    content,
                    layout.target.arch,
                    &layout.sections.outsecs,
                    &layout.relocations.emit_relocs,
                    &layout.script.script_writes,
                );
            }
            if hash_id
                && content_res.is_ok()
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

struct BuildIdRequest<'a, 'link> {
    cache: cache::CacheRecorder<'link>,
    out: &'a mut [u8],
    build_id: Option<(usize, &'a bald_args_elf::BuildId)>,
    content_partials: &'a Option<Vec<DigestPartial>>,
    tail_partials: &'a Option<Vec<DigestPartial>>,
    boundary_chunk: usize,
    tail_chunk: usize,
    retain: Option<&'a std::sync::OnceLock<bald_output_patch::RetainedBuildId>>,
    /// Where the cache needs the finished output's digest (see `digests`).
    digests: Option<&'a OutputDigests>,
}

/// Write the build ID, and note the finished output's digest in `digests`
/// unless a 20-byte content-hash ID, which is that digest, stands for it.
fn write_build_id(request: BuildIdRequest<'_, '_>) {
    let BuildIdRequest {
        cache,
        out,
        build_id,
        content_partials,
        tail_partials,
        boundary_chunk,
        tail_chunk,
        retain,
        digests,
    } = request;
    let whole = |out: &[u8]| {
        if let Some(digests) = digests {
            digests.record_written(out.len() as u64, build_id_digest(out));
        }
    };
    let Some((descriptor, build_id)) = build_id else {
        return whole(out);
    };
    let kind = match build_id {
        bald_args_elf::BuildId::Hash(_) => bald_cache_metadata_types::BuildIdKind::Hash,
        _ => bald_cache_metadata_types::BuildIdKind::Hex,
    };
    let sha256 = build_id.verbatim().is_none() && build_id.len() > bald_layout_types::BUILD_ID_LEN;
    let descriptor_len = if sha256 {
        build_id.len()
    } else {
        build_id.len().min(bald_layout_types::BUILD_ID_LEN)
    };
    cache::record_build_id(
        cache,
        bald_cache_metadata_types::BuildIdRecord::new(
            descriptor as u64,
            descriptor_len as u32,
            kind,
        ),
    );
    match build_id.verbatim() {
        Some(bytes) => {
            out[descriptor..descriptor + bytes.len()].copy_from_slice(bytes);
            whole(out);
        }
        // SHA-256 is one serial pass over the finished image.
        None if sha256 => {
            let digest = bald_output_patch::build_id_bytes(out, descriptor_len);
            if let Some(retain) = retain {
                let _ = retain.set(bald_output_patch::RetainedBuildId {
                    partials: Vec::new(),
                    descriptor,
                    len: descriptor_len,
                });
            }
            out[descriptor..descriptor + descriptor_len].copy_from_slice(&digest);
            whole(out);
        }
        None => {
            let chunks = out.len().div_ceil(DIGEST_CHUNK);
            let mut partials = match (content_partials, tail_partials) {
                (Some(content), Some(tail)) => {
                    let mut partials = Vec::with_capacity(chunks);
                    partials.extend_from_slice(content);
                    partials.extend(digest_partials(out, boundary_chunk, tail_chunk));
                    partials.extend_from_slice(tail);
                    debug_assert_eq!(partials.len(), chunks);
                    partials
                }
                _ => digest_partials(out, 0, chunks),
            };
            let digest = digest_finish(&partials, out.len());
            out[descriptor..descriptor + descriptor_len].copy_from_slice(&digest[..descriptor_len]);
            if let Some(digests) = digests.filter(|_| descriptor_len != DIGEST_LEN) {
                let id = descriptor..descriptor + descriptor_len;
                let written = digest_rewritten(&mut partials, out, id);
                digests.record_written(out.len() as u64, written);
            }
            if let Some(retain) = retain {
                let len = descriptor_len;
                let _ = retain.set(bald_output_patch::RetainedBuildId {
                    partials,
                    descriptor,
                    len,
                });
            }
        }
    }
}

pub fn write(
    request: WriteRequest<'_, '_>,
) -> bald_error::Result<Option<bald_output_unmap::PendingUnmap>> {
    write_inner(request).with_kind(ErrorKind::InternalInvariant)
}

fn write_inner(request: WriteRequest<'_, '_>) -> Result<Option<bald_output_unmap::PendingUnmap>> {
    let WriteRequest {
        output_transaction,
        storage,
        cache,
        path,
        files,
        resolution,
        layout,
        strip_all: strip,
        image_edits,
        apply_dynamic_relocs,
        dynamic_linker: interp_path,
        debug_blobs,
        prepared_output,
        tail_follows,
        retained_build_id,
        final_bytes,
        defer_close,
    } = request;
    let retained_merge_bytes = retained_merge_output_bytes(layout.sections.merge_writes.groups());
    let route = streaming_route(
        prepared_output
            .as_ref()
            .is_some_and(LayoutPrepopulate::streaming_supported),
        layout.image.file_data_end,
        retained_merge_bytes,
    );
    let streaming_write = route.is_some();
    let ordered_chunk_bytes = route.map(|route| route.ordered_chunk_bytes);
    let giant_write = route.is_some_and(|route| route.giant);
    // `-s` drops the static symbol tables' headers too, as GNU ld and lld
    // do, unless --emit-relocs sections still link to `.symtab`.
    let symbol_tables = !strip || !layout.relocations.emit_relocs.is_empty();
    let bald_output_tail::SectionNames {
        bytes: shstrtab,
        offsets: name_offsets,
        symtab: symtab_name,
        strtab: strtab_name,
        symtab_shndx: shndx_name,
        shstrtab: shstrtab_name,
    } = bald_output_tail::section_names(
        &layout.sections.outsecs,
        &layout.sections.order,
        symbol_tables,
    );

    let SymtabPlan {
        local_chunks,
        global_syms,
        local_globals,
        local_idxs,
        global_origins,
    } = &layout.symbols.symtab;

    // Independent startup jobs share one join: the small name-byte reduction
    // over layout's already-gathered symbols and output-file open/rename-aside.
    // A reused inode also builds its ordered copy jobs here (gap restoration
    // needs them before mmap writers); a fresh inode defers the scan into
    // copy+relocate below.
    // Only set_len/mmap need the symbol sizes, so they wait below.
    let tiny_metadata = local_chunks.len() <= 16
        && global_syms.len() <= 16
        && local_chunks
            .iter()
            .try_fold(global_syms.len(), |count, chunk| {
                count.checked_add(chunk.len()).filter(|&count| count <= 16)
            })
            .is_some();
    let metadata_job = || symbol_metadata(&layout.symbols.symtab, tiny_metadata);
    let open_job = move || {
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
                linker_contents: &layout.sections.linker_contents,
            },
            file_data_end: layout.image.file_data_end,
            slots: layout.image.incremental
                && matches!(
                    layout.target.arch,
                    bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86
                ),
            merge_writes: &layout.sections.merge_writes,
            prepared_output,
            ordered_chunk_bytes,
            streaming_write,
            giant_write,
        })
    };
    let (metadata, open_plan) = if tiny_metadata {
        (metadata_job(), open_job())
    } else {
        bald_join::join(rayon::current_num_threads() == 1, metadata_job, open_job)
    };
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
        upfront_code,
    } = open_plan?;
    let bald_output_prepare::OpenedOutput {
        file,
        reused,
        prepared_map,
    } = output?;
    // Sizes are known from the layout-gathered symbols; the tables themselves
    // are assembled directly into the output mapping below. The per-chunk
    // name-byte totals also give the scatter bases that let that assembly
    // run in parallel.
    let (symtab_size, strtab_size, first_global) = if strip {
        (0u64, 0u64, 0u32)
    } else {
        let names: usize = local_meta.iter().sum::<usize>() + global_meta.iter().sum::<usize>();
        (
            (1 + n_locals as u64 + global_syms.len() as u64) * sym_size(layout.target.arch),
            (1 + names) as u64,
            (1 + n_locals + local_globals) as u32,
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
    let symbol_count = symtab_size / sym_size(layout.target.arch);
    let shndx =
        bald_output_tail::ShndxTable::after(shndx_name, strtab_off + strtab_size, symbol_count);
    let shstrtab_off = shndx.map_or(strtab_off + strtab_size, |table| table.end());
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
            layout.sections.order.len() as u64
                + if symbol_tables { 4 } else { 2 }
                + u64::from(shndx.is_some()),
        )
    };
    let total_size = if no_shdrs {
        symtab_off
    } else {
        shoff + shnum * shdr_size(layout.target.arch)
    };

    // Shrinking a reused output truncates its dirty page cache, which ext4
    // flushes synchronously first. When a post-link step rewrites the tail
    // (an in-place .gdb_index), keep the longer file: that step sets the
    // final length, normally the previous run's, and the bytes past
    // `total_size` are never read as part of this image.
    // Truncating an estimate-prepared fresh output drops its dirty excess
    // pages serially (Firefox release: 50 ms), so shrink beside the writes.
    let current_len = file.metadata()?.len();
    let shrink = (!reused && current_len > total_size)
        .then(|| {
            file.try_clone()
                .map(|f| std::thread::spawn(move || f.set_len(total_size)))
        })
        .transpose()?;
    if shrink.is_none() && !(reused && tail_follows && current_len > total_size) {
        file.set_len(total_size)?;
    }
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
        section_bytes: section_file_bytes(&layout.sections.outsecs),
        reused,
        streaming_write,
        upfront: &upfront,
        upfront_code: (&upfront_code, layout.target.arch),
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
            image_edits,
            apply_dynamic_relocs,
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
                symtab_shndx: shndx,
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

    if let Some(shrink) = shrink {
        shrink
            .join()
            .map_err(|_| anyhow::anyhow!("output truncation panicked"))??;
    }

    if !hash_id {
        write_elf_headers(out, elf_header_layout(layout), shoff, shnum)?;
    }

    // The descriptor is the final write because hash IDs cover everything
    // else in the finished output.
    write_build_id(BuildIdRequest {
        cache,
        out,
        build_id: layout
            .metadata
            .build_id
            .as_ref()
            .filter(|metadata| !layout.sections.outsecs[metadata.section.index()].is_nobits())
            .map(|metadata| {
                (
                    bald_output_synthetic::note_offset(
                        &layout.sections.outsecs,
                        &layout.sections.linker_contents,
                        metadata.section,
                    ) + 16,
                    &metadata.value,
                )
            }),
        content_partials: &content_partials,
        tail_partials: &tail_partials,
        boundary_chunk,
        tail_chunk,
        retain: retained_build_id.filter(|_| tail_follows),
        digests: cache::output_digests(cache.read())
            .filter(|_| final_bytes && !tail_follows && needed(&file)),
    });

    // No msync: the page cache is coherent for any subsequent reader, and
    // the kernel writes dirty pages back on its own. An explicit flush would
    // serialize on disk I/O for no correctness benefit.
    //
    // The munmap DOES stay on the critical path, and must: a writable shared
    // mapping holds the inode's writecount, so a build that links and then
    // executes the output gets ETXTBSY until it is gone.
    //
    // On Linux the completed mapping's PTEs are discarded first (MADV_DONTNEED
    // keeps the dirty page-cache bytes); the drop below still releases the
    // writecount before the caller is notified. When .gdb_index is built from
    // this image next, the caller joins a background teardown after it.
    if tail_follows {
        return Ok(Some(bald_output_unmap::discard_in_background(map)));
    }
    if !reused {
        bald_output_unmap::discard_fresh_pages(out, streaming_write);
    } else {
        bald_output_unmap::discard_pages(out);
    }
    drop(map);
    if defer_close {
        bald_output_unmap::close_at_exit(file);
    }
    Ok(None)
}

#[cfg(test)]
mod tests {
    #[cfg(windows)]
    use super::OutputTransaction;
    use bald_output_binary::binary_image_span;
    #[cfg(windows)]
    use bald_output_io::open_output;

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
        output_transaction.commit().unwrap();
        assert_eq!(std::fs::read(&peer).unwrap(), b"peer must survive");
        assert_eq!(std::fs::read(&output).unwrap(), b"new output");

        for aside in output_transaction.take_superseded() {
            drop(std::fs::remove_file(aside));
        }
        drop(std::fs::remove_file(output));
        drop(std::fs::remove_file(peer));
        drop(std::fs::remove_dir(dir));
    }
}
