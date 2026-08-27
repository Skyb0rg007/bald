mod copy;
mod digest;
mod got;
mod merge;

use anyhow::Result;
use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_output_apply_types::Job;
use bald_output_patch::DigestPartial;
use bald_output_synthetic::write as write_synthetic;
use bald_parallel_write::SharedMut;
use bald_resolve_types::Resolution;

pub struct ContentRequest<'a, 'link> {
    pub copy: CopyRequest<'a, 'link>,
    pub debug_blobs: &'a [(u32, Vec<u8>)],
}

pub struct CopyRequest<'a, 'link> {
    pub inputs: CopyInputs<'a, 'link>,
    pub plan: CopyPlan<'a>,
    pub mode: CopyMode,
    pub early_digest: Option<EarlyDigest<'a>>,
}

pub struct CopyInputs<'a, 'link> {
    pub cache: bald_input_cache_state::CacheRef<'link>,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: &'a Layout<'link>,
}

pub struct CopyPlan<'a> {
    pub jobs: &'a [Job],
    pub spans: &'a [(u32, u32, u32)],
    pub job_gaps: &'a [(u32, u32)],
    pub ordered_chunk_bytes: Option<u64>,
}

#[derive(Clone, Copy)]
pub struct CopyMode {
    pub reused: bool,
    pub prepared_covers_output: bool,
    pub retained_merge_bytes: u64,
}

#[derive(Clone, Copy)]
pub struct EarlyDigest<'a> {
    pub boundary_chunk: usize,
    pub early_partials: &'a [std::sync::Mutex<Option<DigestPartial>>],
}

pub fn write_content(request: ContentRequest<'_, '_>, output: &mut [u8]) -> Result<()> {
    let ContentRequest { copy, debug_blobs } = request;
    let copy_error = std::sync::Mutex::new(None);
    let output_view = SharedMut::new(output);
    // SAFETY: this arm writes GOT, discovered merge, and synthetic ranges;
    // the sibling arm owns code-fill ranges only.
    let output = unsafe { output_view.as_mut_slice() };
    let (_, result) = rayon::join(
        || {
            if !copy.mode.reused {
                // SAFETY: code-fill ranges contain no copied input content and
                // are disjoint from the other arm's writes.
                let output = unsafe { output_view.as_mut_slice() };
                bald_output_code_fill::write_code_fill(
                    output,
                    copy.inputs.files,
                    bald_output_code_fill::CodeFillLayout {
                        arch: copy.inputs.layout.arch,
                        outsecs: &copy.inputs.layout.outsecs,
                        placements: &copy.inputs.layout.placements,
                        deletions: &copy.inputs.layout.deletions,
                        veneers: &copy.inputs.layout.veneers,
                    },
                );
            }
        },
        || -> Result<()> {
            let overlapped_merge = copy::run(&copy, &copy_error, output_view)?;
            got::write(
                output,
                copy.inputs.resolution,
                got::GotLayout {
                    arch: copy.inputs.layout.arch,
                    outsecs: &copy.inputs.layout.outsecs,
                    got_sec: copy.inputs.layout.got_sec,
                    got: &copy.inputs.layout.got,
                    values: &copy.inputs.layout.values,
                    tls_base: copy.inputs.layout.tls.map(|tls| tls.vaddr).unwrap_or(0),
                    tp_addr: copy.inputs.layout.tp_addr,
                    shared: copy.inputs.layout.shared,
                    preemptible: copy
                        .inputs
                        .layout
                        .dynamic
                        .as_ref()
                        .map(|dynamic| &dynamic.preemptible),
                },
            );
            if copy.inputs.layout.merge_writes.is_empty() {
                merge::write_discovered(
                    output_view,
                    copy.inputs.files,
                    &copy.inputs.layout.merge_inputs,
                    &copy.inputs.layout.merge,
                    &copy.inputs.layout.outsecs,
                )?;
            } else if !overlapped_merge {
                copy::write_retained_merge(
                    &copy.inputs.layout.merge_writes,
                    &copy.inputs.layout.outsecs,
                    output_view,
                    copy.early_digest,
                    false,
                );
            }
            let layout = copy.inputs.layout;
            write_synthetic(
                output,
                debug_blobs,
                &layout.outsecs,
                layout
                    .ifunc_sections
                    .map(|sections| bald_output_synthetic::IpltLayout {
                        arch: layout.arch,
                        outsecs: &layout.outsecs,
                        sections,
                        resolvers: &layout.iplt_resolvers,
                        pic: layout.pie || layout.shared,
                        got_base: layout.got_base,
                    }),
                bald_output_synthetic::VeneerLayout {
                    outsecs: &layout.outsecs,
                    veneers: &layout.veneers,
                },
                bald_output_synthetic::NoteLayout {
                    outsecs: &layout.outsecs,
                    gnu_property: layout
                        .gnu_property_sec
                        .map(|section| (section, layout.gnu_properties.as_slice())),
                    riscv_attributes: layout.riscv_attributes_sec.zip(
                        layout
                            .riscv_attributes
                            .as_ref()
                            .map(|attributes| attributes.as_slice()),
                    ),
                    package: layout
                        .package_note_sec
                        .zip(layout.package_metadata.as_deref()),
                    memtag: layout
                        .memtag_note_sec
                        .map(|section| (section, layout.memtag_bits)),
                    build_id: layout.build_id_sec.map(|section| {
                        (section, layout.build_id.as_ref().map_or(0, |id| id.len()))
                    }),
                },
            );
            Ok(())
        },
    );
    result?;
    if let Some(error) = copy_error
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        return Err(error);
    }
    Ok(())
}
