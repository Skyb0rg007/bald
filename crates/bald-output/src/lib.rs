use anyhow::Result;
use bald_args_elf::BuildId;
use bald_arithmetic::align_up_pow2 as align_up;
use bald_error::ResultExt as _;
use bald_error_core::ErrorKind;
use bald_input_cache_io::output_digest::{OutputDigests, needed};
use bald_input_cache_state as cache;
use bald_input_storage::LinkStorage;
use bald_input_types::FileRef;
use bald_layout_merge_types::MergeWritePlan;
use bald_layout_placement::{shdr_size, sym_size};
use bald_layout_types::{Layout, SymtabPlan};
use bald_output_apply_eh::{EhLayout, write_eh_frame};
use bald_output_apply_types::{Job, JobGap, JobSpan};
use bald_output_build::DebugBlob;
use bald_output_build::symbol_metadata::{SymbolMetadata, symbol_metadata};
use bald_output_digest::{
    DIGEST_CHUNK, DIGEST_LEN, DigestPartial, build_id_digest, digest_chunk_partial, digest_finish, digest_partials,
    digest_rewritten,
};
use bald_output_dyn::{DynamicLayout, write_dynamic};
use bald_output_image_edits::ImageEdits;
use bald_output_io::OutputTransaction;
use bald_output_patch::write_elf_headers;
use bald_output_policy::output::{PRODUCTION as OUTPUT_POLICY, StreamingWriteRoute};
use bald_output_prepare::{
    MapRequest, MappedOutput, OpenPlan, OpenPlanRequest, Population, map_output, open_and_plan,
    retained_merge_output_bytes, section_file_bytes,
};
use bald_output_prepopulate::LayoutPrepopulate;
use bald_output_unmap::digest_mapped_prefix;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use std::path::Path;

#[inline]
fn streaming_route(
    prepared_output: bool,
    file_data_end: u64,
    retained_merge_bytes: u64,
) -> Option<StreamingWriteRoute> {
    cfg!(target_os = "linux")
        .then(|| OUTPUT_POLICY.streaming_write(prepared_output, file_data_end, retained_merge_bytes))
        .flatten()
}

/// Whether the finished layout has enough output-ordered copy and merge work
/// to repay a dedicated streaming write pool.
pub fn streaming_write_workers(
    file_data_end: u64,
    merge_writes: &MergeWritePlan<'_>,
    prepared_output: bool,
) -> Option<usize> {
    streaming_route(prepared_output, file_data_end, retained_merge_output_bytes(merge_writes.groups()))
        // Streaming copy is memory-bound; keep its pool within the link's
        // selected worker budget rather than reintroducing SMT oversubscription.
        .map(|route| route.workers.min(rayon::current_num_threads()))
}

/// Inputs for materializing a completed ELF layout.
pub struct WriteRequest<'a, 'link> {
    pub report_errors: Option<(&'a bald_args_diagnostics::Diagnostics, bool)>,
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
    /// Receives a hashed build ID's state when a post-link step follows.
    pub retained_build_id: Option<&'a std::sync::OnceLock<bald_output_patch::RetainedBuildId>>,
    /// Nothing rewrites the output after this (no raw `--oformat` image, no
    /// debug post-processing), so the cache may take its digest from the
    /// bytes written here where it needs one.
    pub final_bytes: bool,
    /// Leave the output open for the exiting process to close, after the
    /// fork parent is released: macOS writes back the mapping's dirty pages
    /// when the descriptor closes.
    pub defer_close: bool,
    /// Nothing can execute the output (a shared library without an
    /// interpreter) and a one-shot process reports completion before its
    /// exit joins teardown: unmap it on another thread, after that report.
    pub teardown_after_release: bool,
}

struct ParallelWriteInputs<'a, 'link> {
    report_errors: Option<(&'a bald_args_diagnostics::Diagnostics, bool)>,
    reuse: Option<&'a bald_elf_reuse::Reuse>,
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
    compare_reused: bool,
    preserved_unwind: bool,
    reused: bool,
    prepared_covers_output: bool,
    retained_merge_bytes: u64,
    /// Set when the output is written in output order by a streaming pool;
    /// its chunk size and the giant-output choice exist only then.
    streaming: Option<StreamingWriteRoute>,
}

impl ParallelWriteMode {
    fn streaming_write(self) -> bool {
        self.streaming.is_some()
    }

    fn giant_write(self) -> bool {
        self.streaming.is_some_and(|route| route.giant)
    }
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
    discarded_content: bool,
    content_partials: Option<Vec<DigestPartial>>,
    tail_partials: Option<Vec<DigestPartial>>,
    boundary_chunk: usize,
    tail_chunk: usize,
    hash_id: bool,
    rooms: Vec<(u64, u64)>,
}

fn write_parallel(request: ParallelWriteRequest<'_, '_>) -> Result<ParallelWriteResult> {
    let ParallelWriteRequest {
        out,
        inputs:
            ParallelWriteInputs {
                report_errors,
                reuse,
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
    let compare_reused = mode.compare_reused;
    let serial = rayon::current_num_threads() == 1;
    let symtab_off = tail_plan.symbols.symtab_off;
    let shoff = tail_plan.sections.shoff;
    let shnum = tail_plan.shnum;
    let (content, tail) = out.split_at_mut(symtab_off as usize);
    let boundary_chunk = symtab_off as usize / DIGEST_CHUNK;
    let hash_id = layout.dynamic.info.as_ref().is_none_or(|d| d.layout.android_reloc_count == 0)
        && boundary_chunk > 1
        && layout.metadata.build_id.as_ref().is_some_and(|metadata| {
            matches!(&metadata.value, BuildId::Hash(n)
                if *n <= bald_layout_types::BUILD_ID_LEN)
                && !layout.sections.outsecs[metadata.section].is_nobits()
        })
        && rayon::current_num_threads() >= 8
        && !layout.target.arch.big_endian();
    let tail_chunk = (symtab_off as usize).div_ceil(DIGEST_CHUNK);
    // Image edits change bytes after the copy, so those bytes digest
    // afterwards. Code is digested last anyway: an edit of code alone keeps
    // the streaming digest of everything else.
    let auth_edits = layout
        .dynamic
        .info
        .as_ref()
        .and_then(|d| d.layout.auth_relr.as_ref())
        .is_some_and(|state| state.section.is_some());
    let early_digest_discard = hash_id && mode.streaming_write() && !image_edits.outside_code() && !auth_edits;
    // An `--incremental` link's room after its debug sections is a hole.
    let rooms = if layout.image.incremental {
        bald_layout_unloaded::rooms(&layout.sections.outsecs, &layout.sections.order, symtab_off)
    } else {
        Vec::new()
    };
    if let Some(digests) = cache::output_digests(cache.read()).filter(|_| !rooms.is_empty()) {
        digests.record_unwritten(rooms.clone());
    }
    let zero_chunks = bald_output_digest::whole_chunks(&rooms, boundary_chunk);
    let early_partials: Vec<std::sync::Mutex<Option<DigestPartial>>> = if early_digest_discard {
        (0..boundary_chunk).map(|_| std::sync::Mutex::new(None)).collect()
    } else {
        Vec::new()
    };

    let content_view = bald_parallel_write::SharedMut::new(content);
    let dyn_side = || -> Result<bald_output_plt::RelAddends> {
        // SAFETY: this arm writes only synthetic dynamic sections; REL
        // addends, which may land in .eh_frame, are stored after the join.
        let out = unsafe { content_view.as_mut_slice() };
        let mut thunk_targets = Vec::new();
        if layout.target.arch.is_aarch64()
            && layout
                .dynamic
                .info
                .as_ref()
                .is_some_and(|d| d.metadata.lld && d.layout.plt.entries().is_some_and(|p| p.ibt))
        {
            thunk_targets.extend(layout.relocations.veneers.iter().map(|v| v.target));
            thunk_targets.sort_unstable();
            thunk_targets.dedup();
        }
        let addends = write_dynamic(
            cache,
            out,
            files,
            resolution,
            DynamicLayout {
                compare_reused,
                thunk_targets: &thunk_targets,
                cet: reuse
                    .filter(|_| image_edits.rewrite_endbr && layout.image.slots)
                    .map(|reuse| reuse.session.as_ref()),
                common_sec: layout.sections.common_sec,
                eh_sec: layout.synthetic.eh_sec,
                eh: &layout.synthetic.eh,
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                order: &layout.sections.order,
                placements: &layout.sections.placements,
                merge: &layout.sections.merge,
                got: &layout.synthetic.got,
                got_addr: layout.synthetic.got_addr,
                ppc64_toc: layout.synthetic.ppc64_toc,
                got_sec: layout.synthetic.got_sec,
                interp_sec: layout.synthetic.interp_phdr,
                ifuncs: (&layout.synthetic.iplt, &layout.synthetic.iplt_resolvers),
                ifunc_sections: layout.synthetic.ifunc_sections,
                abs64_sites: &layout.relocations.abs64_sites,
                auth_data_sites: layout.relocations.auth_data_sites.as_deref(),
                global_flags: &layout.relocations.global_flags,
                values: &layout.symbols.values,
                tls_vaddr: layout.synthetic.tls.map(|tls| tls.vaddr).unwrap_or(0),
                pie: layout.image.pie,
                lld: layout.target.lld,
                shared: layout.dynamic.shared,
                gnu_unique: layout.dynamic.gnu_unique,
                android_relr_tags: layout.dynamic.android_relr_tags,
                mark_plt: layout.dynamic.mark_plt,
                ppc64_power10_stubs: layout.target.ppc64_power10_stubs,
                dynamic: layout.dynamic.info.as_deref(),
                deletions: &layout.relocations.deletions,
                relr: layout.relocations.relr.as_deref(),
            },
            interp_path,
        )?;
        Ok(addends)
    };
    // The unwind tables are disjoint from the dynamic sections, and on a
    // large link they would otherwise be written after the copy is done
    // (ClickHouse: 17 ms with nothing beside them).
    let dyn_eh_side = || -> Result<bald_output_plt::RelAddends> {
        let eh_side = || {
            // SAFETY: this arm writes only the .eh_frame and .eh_frame_hdr sections.
            let out = unsafe { content_view.as_mut_slice() };
            write_eh_frame(cache, mode.preserved_unwind, out, files, EhLayout::new(layout, resolution))
        };
        let (addends, eh) = bald_join::join(serial, dyn_side, eh_side);
        let addends = addends?;
        eh?;
        Ok(addends)
    };
    let content_side = || -> Result<()> {
        // SAFETY: this arm owns input content and its padding ranges.
        let out = unsafe { content_view.as_mut_slice() };
        bald_output_content::write_content(
            bald_output_content::ContentRequest {
                copy: bald_output_content::CopyRequest {
                    inputs: bald_output_content::CopyInputs {
                        record_a53: image_edits.record_a53,
                        slots: layout.image.slots,
                        reuse,
                        cache,
                        files,
                        resolution,
                        layout: bald_output_content::ContentLayout::from_layout(layout, files, apply_dynamic_relocs)
                            .with_error_reports(report_errors),
                    },
                    plan: bald_output_content::CopyPlan {
                        jobs: content_plan.jobs,
                        spans: content_plan.spans,
                        job_gaps: content_plan.job_gaps,
                        ordered_chunk_bytes: mode.streaming.map(|route| route.ordered_chunk_bytes),
                    },
                    mode: bald_output_content::CopyMode {
                        compare_reused,
                        reused: mode.reused,
                        prepared_covers_output: mode.prepared_covers_output,
                        retained_merge_bytes: mode.retained_merge_bytes,
                    },
                    early_digest: early_digest_discard.then_some(bald_output_content::EarlyDigest {
                        boundary_chunk,
                        early_partials: &early_partials,
                    }),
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
                    plt_relocations: layout.dynamic.info.as_ref().filter(|_| layout.target.lld).and_then(|dynamic| {
                        let plt = dynamic.layout.plt.entries()?;
                        Some((dynamic.layout.rela_plt_sec?, plt.got))
                    }),
                    dynamic_tables: layout
                        .dynamic
                        .info
                        .as_ref()
                        .filter(|_| layout.target.lld)
                        .map(|dynamic| (dynamic.layout.dynsym_sec, dynamic.layout.dynstr_sec)),
                    arch: layout.target.arch,
                    lld: layout.target.lld,
                    outsecs: &layout.sections.outsecs,
                    order: &layout.sections.order,
                    emit_relocs: &layout.relocations.emit_relocs,
                    link_order_targets: &layout.sections.link_order_targets,
                    verneed_count: layout.dynamic.info.as_ref().map_or(0, |dynamic| dynamic.metadata.verneeds.len()),
                    verdef_count: layout.dynamic.info.as_ref().map_or(0, |dynamic| dynamic.metadata.verdefs.len()),
                },
                symbols: tail_plan.symbols,
                sections: tail_plan.sections,
                mode: bald_output_tail::TailMode {
                    compare_reused,
                    hash_id,
                    tail_chunk,
                    streaming_write: mode.streaming_write(),
                    giant_write: mode.giant_write(),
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
                    || Some(image_edits.prepare(files, resolution, layout, reuse.is_some())),
                )
            } else {
                (bald_join::join(serial, content_side, dyn_eh_side), None)
            };
            // SAFETY: the tail arm writes only at or past `symtab_off`.
            let content = unsafe { content_view.as_mut_slice() };
            // REL addends go in places the copy and GOT writers also fill:
            // store them now, after both, so one write lands last.
            let dyn_eh_res = dyn_eh_res.map(|addends| addends.apply(content, layout.target.arch));
            if auth_edits && content_res.is_ok() && dyn_eh_res.is_ok() {
                content_res = bald_pauth_relr::patch_and_write(content, files, resolution, layout);
            }
            if content_res.is_ok()
                && dyn_eh_res.is_ok()
                && layout.dynamic.info.as_ref().is_some_and(|info| info.layout.memtag_globals.is_some())
            {
                content_res = bald_reloc::memtag::patch(content, files, resolution, layout);
            }
            if let Some(prepared) = prepared.as_ref()
                && content_res.is_ok()
                && dyn_eh_res.is_ok()
            {
                content_res = image_edits.apply(
                    content,
                    files,
                    resolution,
                    layout,
                    prepared,
                    (cache, reuse.map(|reuse| reuse.session.as_ref())),
                );
                let redo = image_edits.redigest(layout).filter(|_| early_digest_discard);
                for chunk in redo.map_or(0..0, |r| r.start / DIGEST_CHUNK..r.end.div_ceil(DIGEST_CHUNK)) {
                    if let Some(partial) = early_partials.get(chunk) {
                        *partial.lock().unwrap_or_else(|poisoned| poisoned.into_inner()) = None;
                    }
                }
            }
            if content_res.is_ok() && dyn_eh_res.is_ok() {
                content_res = bald_output_synthetic::write_auxiliary_remapped(
                    content,
                    layout.target.arch,
                    &layout.sections.outsecs,
                    &layout.relocations.emit_relocs,
                    &layout.script.script_writes,
                    prepared.as_ref().map(|p| &p.arm_relocation_offsets),
                    (!layout.script.script_writes.is_empty()
                        && (!layout.relocations.veneers.is_empty() || !layout.relocations.erratum_patches.is_empty()))
                    .then(|| bald_output_synthetic::VeneerLayout::of(layout)),
                );
            }
            if content_res.is_ok() && dyn_eh_res.is_ok() {
                image_edits.record_state((cache, reuse.map(|reuse| reuse.session.as_ref())));
            }
            if hash_id
                && content_res.is_ok()
                && let Err(error) = write_elf_headers(content, bald_output_header_layout::of(layout), shoff, shnum)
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
                                    if zero_chunks.binary_search(&chunk).is_ok() {
                                        return bald_output_digest::digest_zero_chunk(chunk);
                                    }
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
                    // SAFETY: joined content writers; prefix owns complete shared-file pages.
                    unsafe { digest_mapped_prefix(content, boundary_chunk, compare_reused, &zero_chunks) }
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
        discarded_content: hash_id && compare_reused && !early_digest_discard,
        content_partials,
        tail_partials,
        boundary_chunk,
        tail_chunk,
        hash_id,
        rooms,
    })
}

struct BuildIdRequest<'a, 'link> {
    cache: cache::CacheRecorder<'link>,
    out: &'a mut [u8],
    build_id: Option<(usize, &'a BuildId)>,
    content_partials: &'a Option<Vec<DigestPartial>>,
    tail_partials: &'a Option<Vec<DigestPartial>>,
    boundary_chunk: usize,
    tail_chunk: usize,
    /// The chunks that are room a full link leaves as zeros.
    zero_chunks: &'a [usize],
    retain: Option<&'a std::sync::OnceLock<bald_output_patch::RetainedBuildId>>,
    /// Where the cache needs the finished output's digest (see `digests`).
    digests: Option<&'a OutputDigests>,
    snapshot: bool,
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
        zero_chunks,
        retain,
        digests,
        snapshot,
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
        BuildId::Hash(_) => bald_cache_metadata_types::BuildIdKind::Hash,
        BuildId::Hex(_) | BuildId::Uuid(_) => bald_cache_metadata_types::BuildIdKind::Hex,
    };
    let sha256 = build_id.verbatim().is_none() && build_id.len() > bald_layout_types::BUILD_ID_LEN;
    let descriptor_len = if sha256 { build_id.len() } else { build_id.len().min(bald_layout_types::BUILD_ID_LEN) };
    cache::record_build_id(
        cache,
        bald_cache_metadata_types::BuildIdRecord::new(descriptor as u64, descriptor_len as u32, kind),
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
                _ => bald_output_digest::digest_partials_but(out, zero_chunks),
            };
            let digest = digest_finish(&partials, out.len());
            // A later step that rewrites the image settles its own ID.
            if let Some(path) = cache.read().cache_path().filter(|_| retain.is_none()) {
                bald_build_id_ledger::save(path, out.len(), &partials);
            }
            out[descriptor..descriptor + descriptor_len].copy_from_slice(&digest[..descriptor_len]);
            if snapshot && let Some(digests) = cache::output_digests(cache.read()) {
                digests.record_retained(out.len() as u64, descriptor as u64, digest);
            }
            if let Some(digests) = digests.filter(|d| descriptor_len != DIGEST_LEN || d.required()) {
                let id = descriptor..descriptor + descriptor_len;
                let written = digest_rewritten(&mut partials, out, id);
                digests.record_written(out.len() as u64, written);
            }
            if let Some(retain) = retain {
                let len = descriptor_len;
                let _ = retain.set(bald_output_patch::RetainedBuildId { partials, descriptor, len });
            }
        }
    }
}

pub fn write_reusing(
    request: WriteRequest<'_, '_>,
    reuse: Option<&bald_elf_reuse::Reuse>,
) -> bald_error_core::Result<Option<bald_output_unmap::PendingUnmap>> {
    write_inner(request, reuse).with_kind(ErrorKind::InternalInvariant)
}

fn write_inner(
    request: WriteRequest<'_, '_>,
    reuse: Option<&bald_elf_reuse::Reuse>,
) -> Result<Option<bald_output_unmap::PendingUnmap>> {
    let WriteRequest {
        report_errors,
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
        teardown_after_release,
    } = request;
    let retained_merge_bytes = retained_merge_output_bytes(layout.sections.merge_writes.groups());
    let route = streaming_route(
        prepared_output.as_ref().is_some_and(LayoutPrepopulate::streaming_supported),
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
    } = bald_output_tail::section_names(&layout.sections.outsecs, &layout.sections.order, symbol_tables);

    let SymtabPlan { local_chunks, global_syms, local_globals, .. } = &layout.symbols.symtab;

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
            .try_fold(global_syms.len(), |count, chunk| count.checked_add(chunk.len()).filter(|&count| count <= 16))
            .is_some();
    let metadata_job = || symbol_metadata(&layout.symbols.symtab, tiny_metadata);
    let open_job = move || {
        open_and_plan(OpenPlanRequest {
            output_transaction,
            storage,
            cache,
            path,
            files,
            job_layout: bald_output_build::JobLayout::of(layout),
            file_data_end: layout.image.file_data_end,
            slots: layout.image.slots
                && matches!(layout.target.arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86),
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
    let SymbolMetadata { n_locals, local_bytes: local_meta, global_chunk: gchunk, global_bytes: global_meta } =
        metadata;
    let OpenPlan { output, jobs, spans, job_gaps, upfront, upfront_code } = open_plan?;
    let bald_output_prepare::OpenedOutput { file, reused, prepared_map } = output?;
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
    // Patch support: record where each input symbol's output symtab entry
    // lives, so a size-drift patch (--incremental) can repair st_size in
    // place, and a renamed input (rustc's codegen units, every link) its
    // FILE name. Only standalone objects with cache records keep theirs.
    let record = || {
        if layout.image.slots {
            cache::record_text_slots(cache);
        }
        if !(cache.is_enabled() && !strip) {
            return;
        }
        if layout.image.pie
            && !layout.target.lld
            && bald_input_cache_state::incremental_enabled(cache.read())
            && layout.dynamic.info.as_ref().is_none_or(|info| !info.metadata.shared)
            && let (Some(path), Some(keys)) = (cache.read().cache_path(), cache.name_hash_keys())
        {
            let calls = layout.dynamic.info.as_ref().and_then(|info| info.metadata.gnu_hidden_calls.as_deref());
            bald_elf_replace_state::calls::write(
                path,
                cache.next_generation(),
                calls.into_iter().flatten().map(|&(target, source, fixed)| {
                    let object = files[source.file.index()];
                    let name = object.sym_name(&object.symbols[source.sym.index()]);
                    (
                        (
                            name.len() as u32,
                            bald_input_name::name_bytes_hash(name),
                            bald_input_name::name_confirm(keys, name),
                        ),
                        target.get(),
                        source.file.get(),
                        fixed,
                    )
                }),
            );
        }
        cache::record_symtab_base(cache, symtab_off);
        bald_output_build::symbol_metadata::record_slots(cache, files, &layout.symbols.symtab);
        // And under `--icf`, what was folded into what, which the image
        // does not show: a re-placing patch must leave those bytes be.
        if bald_input_cache_state::incremental_enabled(cache.read())
            && let Some(path) = cache.read().cache_path()
        {
            let sections = &layout.sections;
            let unfolded = sections.icf_folded.is_empty();
            let (held, symbols, names) = if unfolded {
                Default::default()
            } else {
                bald_output_build::symbol_metadata::folds(
                    files,
                    &layout.symbols.symtab,
                    &sections.placements,
                    &sections.outsecs,
                    &sections.icf_folded,
                )
            };
            bald_elf_replace_folds::Folds::new(held, symbols, names).write(path, cache.next_generation());
            // And which sections keep a collecting link's tables as they are.
            let kept =
                resolution.gc_parents.as_deref().and_then(|parents| bald_output_kept::chains(files, layout, parents));
            bald_output_kept::write(kept.as_ref(), path, cache.next_generation());
            if let Some(parents) = resolution.gc_parents.as_deref() {
                bald_output_kept::reach(files, layout, parents, path, cache.next_generation());
            }
            bald_output_kept::room(layout, path, cache.next_generation());
            bald_output_kept::zeroed(files, layout, path, cache.next_generation());
        }
    };
    let strtab_off = symtab_off + symtab_size;
    let symbol_count = symtab_size / sym_size(layout.target.arch);
    let shndx = bald_output_tail::ShndxTable::after(shndx_name, strtab_off + strtab_size, symbol_count);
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
            layout.sections.order.len() as u64 + if symbol_tables { 4 } else { 2 } + u64::from(shndx.is_some()),
        )
    };
    let total_size = if no_shdrs { symtab_off } else { shoff + shnum * shdr_size(layout.target.arch) };
    let compare_reused = bald_output_compare_policy::enabled(total_size as usize, reused);
    bald_output_content_tables::input_hash::prepare(cache, files, &jobs, !compare_reused && !streaming_write);
    let unwind = bald_output_record_copy::coverage::unwind_plan(layout, compare_reused)?;
    let preserved_unwind = unwind.is_some();
    let upfront = if compare_reused {
        let covered = bald_output_record_copy::coverage::plan(layout)?.into_iter().chain(unwind).collect();
        bald_output_prepare::subtract_covered(upfront, covered)
    } else {
        upfront
    };
    // Shrinking a reused output truncates its dirty page cache, which ext4
    // flushes synchronously first. When a post-link step rewrites the tail
    // (an in-place .gdb_index), keep the longer file: that step sets the
    // final length, normally the previous run's, and the bytes past
    // `total_size` are never read as part of this image.
    // Truncating an estimate-prepared fresh output drops its dirty excess
    // pages serially, so shrink beside the writes.
    let current_len = file.metadata()?.len();
    let shrink = (!bald_execution::embedded() && !reused && current_len > total_size)
        .then(|| file.try_clone().map(|f| std::thread::spawn(move || f.set_len(total_size))))
        .transpose()?;
    let same_size_compare = current_len == total_size && compare_reused;
    if shrink.is_none() && !(reused && tail_follows && current_len > total_size) && !same_size_compare {
        file.set_len(total_size)?;
    }
    if output_transaction.staging().prefers_fresh_sparse() {
        bald_output_prepare::allocate_sections(&file, &layout.sections.outsecs, (symtab_off, total_size))?;
    }
    let MappedOutput { mut map, prepared_covers_output, population } = map_output(MapRequest {
        compare_reused,
        path,
        file: &file,
        prepared_map,
        total_size,
        symtab_off,
        section_bytes: section_file_bytes(&layout.sections.outsecs),
        sparse_output: output_transaction.staging().prefers_fresh_sparse(),
        reused,
        streaming_write,
        upfront: &upfront,
        upfront_code: (&upfront_code, layout.target.arch, layout.target.lld),
        stored: &bald_output_prepare::stored_ranges(&layout.sections.outsecs, (symtab_off, total_size)),
    })?;
    let out: &mut [u8] = &mut map[..total_size as usize];

    let written = rayon::in_place_scope(|scope| {
        scope.spawn(|_| record());
        write_parallel(ParallelWriteRequest {
            out,
            inputs: ParallelWriteInputs {
                report_errors,
                reuse,
                cache,
                files,
                resolution,
                layout,
                interp_path,
                image_edits,
                apply_dynamic_relocs,
            },
            content: ContentWritePlan { jobs: &jobs, spans: &spans, job_gaps: &job_gaps, debug_blobs },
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
                compare_reused,
                preserved_unwind,
                reused,
                prepared_covers_output,
                retained_merge_bytes,
                streaming: route,
            },
            population,
        })
    });
    let ParallelWriteResult {
        discarded_content,
        content_partials,
        tail_partials,
        boundary_chunk,
        tail_chunk,
        hash_id,
        rooms,
    } = written?;

    if let Some(shrink) = shrink {
        shrink.join().map_err(|_| anyhow::anyhow!("output truncation panicked"))??;
    }

    if !hash_id {
        write_elf_headers(out, bald_output_header_layout::of(layout), shoff, shnum)?;
    }

    if !no_shdrs && layout.dynamic.info.as_ref().is_some_and(|d| d.layout.android_reloc_count > 0) {
        bald_android_relocs::finalize_headers(
            out,
            &layout.sections.outsecs,
            &layout.sections.order,
            shoff as usize,
            (!layout.target.arch.is_32bit(), layout.target.arch.big_endian(), layout.target.arch.uses_rela()),
        )?;
    }
    // The descriptor is the final write because hash IDs cover everything
    // else in the finished output.
    #[cfg(target_os = "linux")]
    let snapshot = final_bytes
        && !tail_follows
        && storage.is_one_shot()
        && cache.is_enabled()
        && !bald_input_cache_io::output_digest::forked()
        && layout.metadata.build_id.as_ref().is_some_and(|m| matches!(m.value, BuildId::Hash(DIGEST_LEN)))
        && out.len() as u64 >= bald_retained_build_id::MIN_SIZE
        && rayon::current_thread_index().is_some()
        && rayon::current_num_threads() > 1
        && bald_output_retain::driven_by_rustc(files.iter().map(|file| file.name))
        && bald_retained_build_id::supported(&file);
    #[cfg(not(target_os = "linux"))]
    let snapshot = false;
    write_build_id(BuildIdRequest {
        snapshot,
        cache,
        out,
        build_id: layout
            .metadata
            .build_id
            .as_ref()
            .filter(|metadata| !layout.sections.outsecs[metadata.section].is_nobits())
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
        zero_chunks: &bald_output_digest::whole_chunks(&rooms, usize::MAX),
        // Rehash any post-link rewrite from this state to cover final bytes.
        retain: retained_build_id.filter(|_| tail_follows || !final_bytes),
        digests: cache::output_digests(cache.read())
            .filter(|d| final_bytes && !tail_follows && (d.required() || needed(&file))),
    });

    bald_relink_lazy_capture::capture(cache, files, layout, out, final_bytes && !tail_follows);

    // No msync: coherent page-cache bytes are written back by the kernel;
    // an explicit flush would serialize I/O for no correctness benefit.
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
    // Only `execve` refuses a file with a writable mapping (ETXTBSY), and
    // nothing executes a shared library without an interpreter: its teardown
    // can outlast the release, joined by the exiting process.
    if teardown_after_release && !defer_close {
        return Ok(Some(bald_output_unmap::discard_in_background(map)));
    }
    if !reused {
        bald_output_unmap::discard_fresh_pages(out, streaming_write);
    } else if !discarded_content {
        bald_output_unmap::discard_pages(out);
    }
    drop(map);
    if defer_close {
        bald_output_unmap::close_at_exit(file);
    }
    Ok(None)
}
