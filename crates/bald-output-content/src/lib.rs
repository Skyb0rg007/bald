mod copy;
use bald_output_content_tables::{digest, got, merge};

use anyhow::Result;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{MergeWritePlan, OutputSectionId};
use bald_layout_types::{Layout, MetadataSection};
use bald_output_apply_types::{Job, JobGap, JobSpan, RelocationLayout, UnappliedPlaces};
use bald_output_build::DebugBlob;
use bald_output_patch::DigestPartial;
use bald_output_synthetic::{
    IpltLayout, NoteLayout, SectionValue, VeneerLayout, write as write_synthetic,
};
use bald_parallel_write::SharedMut;
use bald_resolve_types::Resolution;

pub struct ContentRequest<'a, 'link> {
    pub copy: CopyRequest<'a, 'link>,
    pub debug_blobs: &'a [DebugBlob],
}

pub struct CopyRequest<'a, 'link> {
    pub inputs: CopyInputs<'a, 'link>,
    pub plan: CopyPlan<'a>,
    pub mode: CopyMode,
    pub early_digest: Option<EarlyDigest<'a>>,
}

pub struct CopyInputs<'a, 'link> {
    pub cache: bald_input_cache_state::CacheRecorder<'link>,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: ContentLayout<'a, 'link>,
}

/// Immutable final-layout state consumed by content workers, assembled once at
/// the output boundary so worker code is independent of the final phase bag.
#[derive(Clone, Copy)]
pub struct ContentLayout<'a, 'link> {
    relocation: RelocationLayout<'a, 'link>,
    icf_folded: &'a bald_folded_sections::FoldedSections,
    merge_inputs: &'a [InputSectionId],
    merge_writes: &'a MergeWritePlan<'a>,
    image: &'a bald_layout_types::ImageLayout,
    stubs: VeneerLayout<'a>,
    got_sec: Option<OutputSectionId>,
    iplt: Option<IpltLayout<'a>>,
    notes: NoteLayout<'a>,
    sframe: Option<&'a MetadataSection<bald_sframe::Plan>>,
}

impl<'a, 'link> ContentLayout<'a, 'link> {
    /// `apply_dynamic_relocs` false: the writers leave zero where a RELA
    /// dynamic relocation's loader fills in the value.
    pub fn from_layout(
        layout: &'a Layout<'link>,
        files: &'a [FileRef<'link>],
        apply_dynamic_relocs: bool,
    ) -> Self {
        let mut relocation = RelocationLayout::from_layout(layout).with_files(files);
        relocation.unapplied = UnappliedPlaces::of(layout).filter(|_| !apply_dynamic_relocs);
        Self {
            relocation,
            icf_folded: &layout.sections.icf_folded,
            merge_inputs: &layout.sections.merge_inputs,
            merge_writes: &layout.sections.merge_writes,
            image: &layout.image,
            stubs: VeneerLayout {
                outsecs: &layout.sections.outsecs,
                veneers: &layout.relocations.veneers,
                patches: &layout.relocations.erratum_patches,
                arch: layout.target.arch,
                arm_pre_v7: layout.target.arm_cpu_arch < 10,
            },
            got_sec: layout.synthetic.got_sec,
            iplt: layout.synthetic.ifunc_sections.map(|sections| IpltLayout {
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                sections,
                resolvers: &layout.synthetic.iplt_resolvers,
                pic: layout.image.pie || layout.dynamic.shared,
                got_base: layout.synthetic.got_base,
                ibt: layout.metadata.landing_pads,
                // Every IFUNC slot has an IRELATIVE record, static or not.
                unapplied: !apply_dynamic_relocs
                    && (sections.rela_iplt.is_some() || layout.dynamic.info.is_some()),
            }),
            notes: NoteLayout {
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                gnu_property: layout
                    .metadata
                    .gnu_property
                    .as_ref()
                    .map(|metadata| SectionValue::new(metadata.section, metadata.value.as_slice())),
                riscv_attributes: layout
                    .metadata
                    .riscv_attributes
                    .as_ref()
                    .map(|metadata| SectionValue::new(metadata.section, metadata.value.as_slice())),
                package: layout
                    .metadata
                    .package
                    .as_ref()
                    .map(|metadata| SectionValue::new(metadata.section, metadata.value.as_str())),
                memtag: layout
                    .metadata
                    .memtag
                    .as_ref()
                    .map(|metadata| SectionValue::new(metadata.section, metadata.value)),
                build_id: layout
                    .metadata
                    .build_id
                    .as_ref()
                    .map(|metadata| SectionValue::new(metadata.section, metadata.value.len())),
            },
            sframe: layout.metadata.sframe.as_ref(),
        }
    }

    fn code_fill(self) -> bald_output_code_fill::CodeFillLayout<'a, 'link> {
        bald_output_code_fill::CodeFillLayout {
            arch: self.relocation.arch,
            outsecs: self.relocation.outsecs,
            placements: self.relocation.placements,
            merge: self.relocation.merge,
            deletions: self.relocation.deletions,
            stubs: self.stubs,
            image: self.image,
        }
    }

    fn got(self) -> got::GotLayout<'a, 'link> {
        got::GotLayout::of(self.relocation, self.got_sec)
    }
}

pub struct CopyPlan<'a> {
    pub jobs: &'a [Job],
    pub spans: &'a [JobSpan],
    pub job_gaps: &'a [JobGap],
    pub ordered_chunk_bytes: Option<usize>,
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
            // SAFETY: code-fill and filler ranges contain no copied input
            // content and are disjoint from the other arm's writes.
            let output = unsafe { output_view.as_mut_slice() };
            bald_output_code_fill::write_code_fill(
                output,
                copy.inputs.files,
                copy.inputs.layout.code_fill(),
                copy.mode.reused,
            );
        },
        || -> Result<()> {
            let copy_run = copy::run(&copy, &copy_error, output_view)?;
            got::write(output, copy.inputs.resolution, copy.inputs.layout.got())?;
            if copy.inputs.layout.merge_writes.is_empty() {
                merge::write_discovered(
                    output_view,
                    copy.inputs.files,
                    copy.inputs.layout.merge_inputs,
                    copy.inputs.layout.relocation.merge,
                    copy.inputs.layout.relocation.outsecs,
                )?;
            } else if !copy_run.overlapped_merge() {
                copy::write_retained_merge(
                    copy.inputs.layout.merge_writes.groups(),
                    copy.inputs.layout.relocation.outsecs,
                    output_view,
                    copy.early_digest,
                    false,
                    copy_run,
                );
            }
            let layout = copy.inputs.layout;
            write_synthetic(
                output,
                debug_blobs,
                layout.relocation.outsecs,
                layout.iplt,
                layout.stubs,
                layout.notes,
            )?;
            if let Some(sframe) = layout.sframe {
                let section = &layout.relocation.outsecs[sframe.section.index()];
                let (files, values) = (copy.inputs.files, layout.relocation.values);
                bald_sframe::write(output, &sframe.value, section, files, values)?;
            }
            Ok(())
        },
    );
    result?;
    if let Some(error) = copy_error
        .into_inner()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
    {
        return Err(
            bald_error::categorize(bald_error::ErrorKind::MalformedInput, error).into_anyhow(),
        );
    }
    Ok(())
}
