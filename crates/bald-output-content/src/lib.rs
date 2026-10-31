mod copy;
use anyhow::Result;
use bald_input_types::{FileRef, InputSectionId};
use bald_layout_merge_types::{MergeWritePlan, OutputSectionId};
use bald_layout_types::{Layout, MetadataSection};
use bald_output_apply_types::{Job, JobGap, JobSpan, RelocationLayout, UnappliedPlaces};
use bald_output_build::DebugBlob;
use bald_output_content_tables::{digest, got, merge, validate};
use bald_output_digest::DigestPartial;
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
    pub record_a53: bool,
    pub reuse: Option<&'a bald_elf_reuse::Reuse>,
    pub cache: bald_input_cache_state::CacheRecorder<'link>,
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub layout: ContentLayout<'a, 'link>,
}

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
    script_writes: &'a [bald_layout_script_types::ScriptWrite],
    linker_contents: &'a [(OutputSectionId, u64, u64)],
}

impl<'a, 'link> ContentLayout<'a, 'link> {
    pub fn with_error_reports(
        mut self,
        reports: Option<(&'a bald_args_diagnostics::Diagnostics, bool)>,
    ) -> Self {
        self.relocation.report_errors = reports.map(|(diagnostics, _)| diagnostics);
        self.relocation.suppress_textrel = reports.is_some_and(|(_, text)| text);
        self
    }
    pub fn from_layout(
        layout: &'a Layout<'link>,
        files: &'a [FileRef<'link>],
        apply_dynamic_relocs: bool,
    ) -> Self {
        let mut relocation = RelocationLayout::from_layout(layout, files);
        relocation.unapplied = UnappliedPlaces::of(layout)
            .filter(|places| {
                !apply_dynamic_relocs
                    || relocation.lld
                        && layout.target.arch.uses_rela()
                        && (!places.glob_dat.is_empty()
                            || places.abs64_sites.iter().any(|sites| !sites.is_empty()))
            })
            .map(|mut places| {
                places.apply_relative = apply_dynamic_relocs;
                places
            });
        Self {
            relocation,
            icf_folded: &layout.sections.icf_folded,
            merge_inputs: &layout.sections.merge_inputs,
            merge_writes: &layout.sections.merge_writes,
            image: &layout.image,
            linker_contents: &layout.sections.linker_contents,
            stubs: VeneerLayout {
                ppc64_toc: layout.synthetic.ppc64_toc,
                ppc64_power10_stubs: layout.target.ppc64_power10_stubs,
                outsecs: &layout.sections.outsecs,
                veneers: &layout.relocations.veneers,
                patches: &layout.relocations.erratum_patches,
                arch: layout.target.arch,
                arm_thunks: bald_elf_arm::branch::ThunkStyle::new(
                    layout.target.arm_cpu_arch,
                    layout.target.arm_m_profile,
                    layout.image.pie || layout.dynamic.shared,
                )
                .without_literals(
                    layout
                        .sections
                        .outsecs
                        .iter()
                        .any(|s| s.flags & 0x2000_0000 != 0),
                ),
            },
            got_sec: layout.synthetic.got_sec,
            iplt: layout.synthetic.ifunc_sections.map(|sections| IpltLayout {
                arm_thumb: layout.metadata.arm_thumb(layout.target.arch),
                ppc64_power10_stubs: layout.target.ppc64_power10_stubs,
                arch: layout.target.arch,
                outsecs: &layout.sections.outsecs,
                sections,
                resolvers: &layout.synthetic.iplt_resolvers,
                pic: layout.image.pie || layout.dynamic.shared,
                got_base: if layout.target.arch.is_ppc64() {
                    layout.synthetic.ppc64_toc.wrapping_sub(0x8000)
                } else {
                    layout.synthetic.got_base
                },
                ibt: layout.metadata.landing_pads,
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
                    .map(|metadata| SectionValue::new(metadata.section, metadata.value.as_slice())),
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
            script_writes: &layout.script.script_writes,
        }
    }

    fn code_fill(self) -> bald_output_code_fill::CodeFillLayout<'a, 'link> {
        bald_output_code_fill::CodeFillLayout {
            arch: self.relocation.arch,
            lld: self.relocation.lld,
            outsecs: self.relocation.outsecs,
            placements: self.relocation.placements,
            merge: self.relocation.merge,
            deletions: self.relocation.deletions,
            stubs: self.stubs,
            image: self.image,
            linker_contents: self.linker_contents,
            script_writes: self.script_writes,
        }
    }

    fn got(self) -> got::GotLayout<'a, 'link> {
        got::GotLayout::of(self.relocation, self.got_sec)
    }
}

fn early_chunks(copy: &CopyRequest<'_, '_>) -> Option<digest::EarlyChunks> {
    let digest = copy.early_digest?;
    let layout = copy.inputs.layout;
    let outsecs = layout.relocation.outsecs;
    let range = |id: OutputSectionId, from: u64, to: u64| {
        let offset = outsecs[id].offset;
        ((offset + from).get(), (offset + to).get())
    };
    let groups = layout.merge_writes.groups();
    // Without a retained plan, discover merged strings after copying.
    let discovered = groups.is_empty().then_some(layout.relocation.merge);
    let script = layout.script_writes.iter();
    Some(digest::EarlyChunks::plan(
        digest.boundary_chunk,
        digest::ChunkWriters {
            sections: &mut outsecs
                .iter()
                .filter(|section| !section.is_nobits())
                .map(|section| (section.offset.get(), (section.offset + section.size).get())),
            groups: &mut groups.iter().map(|group| {
                let (first, last) = group.first_and_last();
                let end = last.out_off + last.bytes().len() as u32;
                range(group.outsec, first.out_off.into(), end.into())
            }),
            copies: &mut copy.plan.spans.iter().map(|span| {
                let jobs = &copy.plan.jobs[span.range()];
                let (start, end) = (jobs[0].output.start(), jobs[jobs.len() - 1].output.end());
                (start as u64, end as u64)
            }),
            others: &mut script
                .map(|write| range(write.out_sec, write.offset, write.offset + write.len))
                .chain(
                    discovered.into_iter().flatten().map(|fragments| {
                        range(fragments.outsec, 0, outsecs[fragments.outsec].size)
                    }),
                )
                .chain(
                    layout
                        .linker_contents
                        .iter()
                        .map(|&(id, from, to)| range(id, from, to)),
                ),
        },
    ))
}

pub struct CopyPlan<'a> {
    pub jobs: &'a [Job],
    pub spans: &'a [JobSpan],
    pub job_gaps: &'a [JobGap],
    pub ordered_chunk_bytes: Option<usize>,
}

#[derive(Clone, Copy)]
pub struct CopyMode {
    pub compare_reused: bool,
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
    // Copy jobs refill reused gaps too. Relaxed fall-through padding must
    // run after those stores, rather than racing their default trap fill.
    let fill = copy.inputs.layout.code_fill();
    let defer_fill = copy.mode.reused
        && fill.lld
        && matches!(
            fill.arch,
            bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64
        )
        && !fill.deletions.is_empty();
    let (_, result) = rayon::join(
        || {
            // SAFETY: code-fill and filler ranges contain no copied input
            // content and are disjoint from the other arm's writes.
            let output = unsafe { output_view.as_mut_slice() };
            if !defer_fill {
                bald_output_code_fill::write_code_fill(
                    output,
                    copy.inputs.files,
                    copy.inputs.layout.code_fill(),
                    copy.mode.reused,
                );
            }
        },
        || -> Result<()> {
            let chunks = if defer_fill {
                None
            } else {
                early_chunks(&copy)
            };
            let copy_run = copy::run(&copy, chunks.as_ref(), &copy_error, output_view)?;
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
                    copy.early_digest.zip(chunks.as_ref()),
                    false,
                    copy_run,
                );
            }
            let layout = copy.inputs.layout;
            let a53 = (copy.inputs.record_a53
                && bald_input_cache_state::incremental_enabled(copy.inputs.cache.read())
                && matches!(
                    layout.relocation.arch,
                    bald_elf_types::Arch::Aarch64 | bald_elf_types::Arch::Aarch64Be
                ))
            .then(|| {
                copy.inputs.reuse.and_then(|_| {
                    bald_elf_incr_errata::record::Capture::new(
                        output,
                        copy.inputs.files,
                        copy.inputs.cache,
                        (layout.relocation.placements, layout.relocation.outsecs),
                        layout.stubs.patches,
                    )
                })
            })
            .flatten();
            write_synthetic(
                output,
                debug_blobs,
                layout.relocation.outsecs,
                layout.iplt,
                layout.stubs,
                layout.notes,
                layout.linker_contents,
            )?;
            if let Some(a53) = a53
                && let Some(reuse) = copy.inputs.reuse
            {
                let _ = a53.finish(output, &reuse.session);
            }
            if let Some(sframe) = layout.sframe {
                let outsecs = layout.relocation.outsecs;
                let section = &outsecs[sframe.section];
                let (files, values) = (copy.inputs.files, layout.relocation.values);
                bald_sframe::write(
                    output,
                    &sframe.value,
                    section,
                    outsecs,
                    files,
                    values,
                    layout.relocation.symbol_flags,
                )?;
            }
            Ok(())
        },
    );
    result?;
    if defer_fill {
        bald_output_code_fill::write_code_fill(output, copy.inputs.files, fill, true);
    }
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
