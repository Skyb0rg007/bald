//! Layout phase 2: dynamic symbol selection, relocation demand, and synthetic
//! section sizing.

mod sections;

use bald_layout_dyn_inputs::{inputs, relocations};

use anyhow::Result;

#[cfg(test)]
use bald_elf_hash::{elf_hash, gnu_hash};
use bald_elf_types::{SHF_ALLOC, SHF_WRITE, SHT_PROGBITS};
use bald_input_types::{DsoId, FileRef, SectionRelocationId};
#[cfg(test)]
use bald_layout_dyn_common::dynamic_symbol_hashes;
use bald_layout_dyn_scan::{ScanOptions, ScanPre};
use bald_layout_dyn_select::SelectionOptions;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::{EhFrames, OutSecs};
use bald_layout_types::{DynInfo, DynamicMetadata, GlobalSet, GotTable, IfuncSections, IpltTable};
use bald_resolve_types::Resolution;

use bald_layout_dyn_got::{IfuncRouting, configure_got_section, configure_ifunc_sections};
use inputs::DynamicInputs;
use relocations::{
    count_abs64_dynamic_relocations, count_got_relative_relocations, finalize_global_flags,
};
use sections::{DynamicSectionPlan, configure_dynamic_sections};

/// Dynamic-layout policy grouped by the downstream subsystem that consumes
/// each part. The root linker options never cross this crate boundary.
#[derive(Clone, Copy)]
pub struct DynamicOptions<'a> {
    pub scan: ScanOptions<'a>,
    pub selection: SelectionOptions<'a>,
    pub info: bald_layout_dyn_info::DynInfoOptions<'a>,
    pub output: DynamicOutputOptions<'a>,
    pub script: Option<&'a bald_script_sections::Sections>,
    pub pack_relative_relocs: bool,
}

#[derive(Clone, Copy)]
pub struct DynamicOutputOptions<'a> {
    pub arch: bald_elf_types::Arch,
    pub lld: bool,
    pub shared: bool,
    pub pie: bool,
    pub interp: &'a str,
    /// A PIE whose interpreter the command line named: it gets PT_INTERP,
    /// and the loader binds its undefined weak symbols, even without shared
    /// libraries, as in GNU ld and lld. Otherwise such a PIE is static.
    pub pie_loader: bool,
    pub hash_style: bald_args_elf::HashStyle,
    pub android_relr_tags: bool,
    pub mark_plt: bool,
    /// ARM `--long-plt`.
    pub arm_long_plt: bool,
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
    pub bind_now: bool,
    pub symbolic: bool,
    pub dt_flags_1: u64,
    pub gnu_flags_1: u64,
    pub dt_flags: u64,
    /// `-z text` (the default): a dynamic relocation against a read-only
    /// section fails the link instead of marking the output DT_TEXTREL.
    pub text: bool,
    /// `-z rodynamic`: `.dynamic` is read-only and has no DT_DEBUG slot.
    pub rodynamic: bool,
    /// Landing pads in the PLT: the merged output claims IBT or BTI, or
    /// `-z ibtplt` asked for them.
    pub ibt_plt: bool,
    /// `-z pac-plt`: AArch64 PLT entries authenticate their target.
    pub pac_plt: bool,
    /// `-z retpolineplt`: x86 PLT and `.iplt` stubs branch through a
    /// retpoline; it outranks `ibt_plt`, as in lld.
    pub retpoline_plt: bool,
    pub spare_dynamic_tags: u64,
    /// `--section-start`/`-T` places a section by hand.
    pub placed_sections: bool,
}

/// Everything phase 2 decides.
#[derive(Clone)]
pub struct DynShape {
    pub got: GotTable,
    pub iplt: IpltTable,
    /// Per file: (section, relocation index) of every abs64 site in the
    /// scanned sections — the write-phase dynamic-relocation emitters walk
    /// this instead of re-streaming every relocation.
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub ifunc_sections: Option<IfuncSections>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub got_sec: Option<OutputSectionId>,
}

impl DynShape {
    /// A reused shape has already sized its ordinary and packed relative
    /// tables. Rebuild only if code deletion changes that partition.
    pub fn can_rebin(&self, files: &[FileRef], deletions: &Deletions, word: u64) -> Result<bool> {
        if self
            .dyn_info
            .as_ref()
            .is_none_or(|info| info.layout.relr_dyn_sec.is_none())
        {
            return Ok(true);
        }
        Ok(!bald_reloc::relr_packability_changed(
            files,
            &self.abs64_sites,
            deletions,
            word,
        )?)
    }
    /// A copy for another address assignment. Chrome's abs64 sites and
    /// `.eh_frame` fragments, about two million, took 3.6 ms to clone on one
    /// thread.
    pub fn duplicate(&self) -> Self {
        use rayon::prelude::*;
        let (abs64_sites, frags) = rayon::join(
            || self.abs64_sites.par_iter().cloned().collect(),
            || self.eh.frags.par_iter().cloned().collect(),
        );
        Self {
            got: self.got.clone(),
            iplt: self.iplt.clone(),
            abs64_sites,
            global_flags: self.global_flags.clone(),
            dyn_info: self.dyn_info.clone(),
            ifunc_sections: self.ifunc_sections,
            eh: EhFrames {
                frags,
                size: self.eh.size,
                fde_count: self.eh.fde_count,
                base: self.eh.base,
                unsorted: self.eh.unsorted.clone(),
                wide_hdr: self.eh.wide_hdr,
            },
            eh_sec: self.eh_sec,
            eh_hdr_sec: self.eh_hdr_sec,
            got_sec: self.got_sec,
        }
    }
}

struct RelrPolicy {
    provider: Option<DsoId>,
    enabled: bool,
    size_hint: u64,
}

impl RelrPolicy {
    fn determine(
        dsos: &[bald_dynamic::SharedObject],
        pack_relative_relocs: bool,
        shared: bool,
        pic: bool,
        size_hint: u64,
    ) -> Self {
        let needs_marker = pack_relative_relocs && pic && (shared || !dsos.is_empty());
        let provider = needs_marker
            .then(|| dsos.iter().position(|dso| dso.provides_relr_ver))
            .flatten()
            .map(DsoId::from_usize_unchecked);
        Self {
            provider,
            enabled: pack_relative_relocs && pic && (!needs_marker || provider.is_some()),
            size_hint,
        }
    }
}

/// Own preemption state exactly once while preserving the distinction
/// between a link with no dynamic metadata and one whose metadata owns it.
#[expect(
    clippy::large_enum_variant,
    reason = "boxing would add a heap allocation to every dynamic link; this phase-local value is moved once and never collected"
)]
enum DynamicMetadataState {
    Disabled(GlobalSet),
    Enabled(DynamicMetadata),
}

impl DynamicMetadataState {
    fn metadata(&self) -> Option<&DynamicMetadata> {
        match self {
            Self::Disabled(_) => None,
            Self::Enabled(metadata) => Some(metadata),
        }
    }

    fn preemptible(&self) -> &GlobalSet {
        match self {
            Self::Disabled(preemptible) => preemptible,
            Self::Enabled(metadata) => &metadata.preemptible,
        }
    }

    fn into_metadata(self) -> Option<DynamicMetadata> {
        match self {
            Self::Disabled(_) => None,
            Self::Enabled(metadata) => Some(metadata),
        }
    }
}

/// Whether input sections went into output section `name`, which may still
/// be empty: inputs in a section the linker also fills are set aside until
/// its contents are sized (`bald_layout_bin::hosted`).
fn has_inputs(outsecs: &OutSecs, placements: &[&mut [Placement]], name: &[u8]) -> bool {
    let Some(&section) = outsecs.by_name.get(name) else {
        return false;
    };
    outsecs.secs[section.index()].size > 0
        || placements.iter().any(|file| {
            file.iter()
                .any(|p| p.out_sec.output_section() == Some(section))
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic layout consumes independent narrow phase inputs"
)]
pub fn build_dynamic_shape(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    placements: &[&mut [Placement]],
    opts: DynamicOptions<'_>,
    relr_size_hint: u64,
    pre: Option<ScanPre>,
    deletions: &Deletions,
) -> Result<DynShape> {
    let pic = opts.output.pie || opts.output.shared;
    let relr = RelrPolicy::determine(
        dsos,
        opts.pack_relative_relocs,
        opts.output.shared,
        pic,
        relr_size_hint,
    );
    let DynamicInputs {
        mut exports,
        dso_name_globals,
        library_exports,
        export_node,
        mut explicit_ver,
        preemptible,
        mut global_flags,
        got,
        iplt,
        import_flags,
        mut import_order,
        naked_dynamic_imports,
        abs64_sites,
        notoc_plt,
    } = inputs::collect(files, dsos, resolution, outsecs, placements, opts.scan, pre)?;

    let dynamic = if dynamic_sections_disabled(
        !dsos.is_empty(),
        opts.output.shared,
        opts.output.pie,
        opts.script,
    ) {
        DynamicMetadataState::Disabled(preemptible)
    } else {
        let mut selection = bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            resolution,
            opts.selection,
            &import_flags,
            &import_order,
            &naked_dynamic_imports,
        )?;
        if opts.scan.prepare.dynamic_undefined_weak == Some(false) {
            bald_layout_dyn_inputs::weak::localize(
                resolution,
                &mut selection,
                &mut import_order,
                &mut global_flags,
            );
        }
        bald_layout_dyn_refs::warn_missing_needed(
            dsos,
            &opts.scan.prepare,
            &selection.used_dsos,
            opts.info.diagnostics,
            opts.info.replay_warning,
        );
        bald_layout_dyn_refs::check_excluded_references(
            files,
            dsos,
            resolution,
            &opts.scan.prepare,
            (&selection.used_dsos, placements),
        )?;
        bald_layout_dyn_scan::drop_unneeded_exports(
            files,
            dsos,
            resolution,
            &opts.scan.prepare,
            &selection.used_dsos,
            (&mut exports, library_exports),
            &mut explicit_ver,
        );
        let mut metadata =
            bald_layout_dyn_info::build_dyn_info(bald_layout_dyn_info::DynInfoRequest {
                files,
                dsos,
                resolution,
                dso_name_globals: &dso_name_globals,
                outsecs,
                options: opts.info,
                import_flags: &import_flags,
                import_order: &import_order,
                exports,
                export_node,
                explicit_ver,
                preemptible,
                selection,
                relr_provider: relr.provider,
                mark_plt: opts.output.mark_plt && opts.output.arch == bald_elf_types::Arch::X86_64,
            })?;
        metadata.ppc64_multi_toc = notoc_plt;
        DynamicMetadataState::Enabled(metadata)
    };

    // ppc64's PLT entries are never function addresses, so never base-relative,
    // and ppc32's, x86-64's, AArch64's and RISC-V's are only when canonical
    // (see the import classification).
    let address_plts = bald_reloc::canonical_plts(opts.output.arch, dynamic.metadata());
    let base_relative_dynamic = dynamic
        .metadata()
        .map(|info| bald_reloc::BaseRelativeDynamic {
            preemptible: &info.preemptible,
            shared: info.shared,
            plt_map: match opts.output.arch {
                bald_elf_types::Arch::Ppc64
                | bald_elf_types::Arch::Ppc64Be
                | bald_elf_types::Arch::Ppc64V1 => &address_plts,
                arch if bald_reloc::plain_plts(arch) => &address_plts,
                _ => &info.plt_map,
            },
            copies: &info.copies,
        });
    finalize_global_flags(
        files,
        resolution,
        base_relative_dynamic,
        dynamic.preemptible(),
        &mut global_flags,
    );
    let count_absolute = if opts.script.is_some() {
        count_abs64_dynamic_relocations::<true>
    } else {
        count_abs64_dynamic_relocations::<false>
    };
    let mut counts = count_absolute(
        files,
        resolution,
        dynamic.metadata().is_some(),
        dynamic.preemptible(),
        &global_flags,
        &abs64_sites,
        pic,
        relr.enabled.then(|| opts.output.arch.word_size()),
        (&outsecs.secs, placements),
        opts.output.arch,
        deletions,
    )?;
    if opts.output.text && dynamic.metadata().is_some() {
        relocations::refuse_textrel(files, counts.first_textrel, opts.output.arch)?;
    }
    counts.relative += count_got_relative_relocations(
        files,
        dynamic
            .metadata()
            .map(|metadata| metadata.glob_dat.as_slice()),
        &global_flags,
        &got,
        pic,
    );
    // As in ld: the loader runs DT_PREINIT_ARRAY for executables only.
    if opts.output.shared
        && outsecs
            .by_name
            .get(b".preinit_array".as_slice())
            .is_some_and(|&s| outsecs.secs[s.index()].size != 0)
    {
        anyhow::bail!(".preinit_array section is not allowed in DSO");
    }
    let ifunc_routing = IfuncRouting::new(
        dynamic.metadata().is_some(),
        opts.output.shared,
        !dsos.is_empty(),
        dynamic
            .metadata()
            .is_some_and(|metadata| !metadata.plt_syms.is_empty()),
        opts.output.arch,
    );
    let dyn_info = dynamic.into_metadata().map(|metadata| {
        configure_dynamic_sections(
            metadata,
            outsecs,
            resolution,
            &got,
            &iplt,
            DynamicSectionPlan {
                script: opts.script,
                global_flags: &global_flags,
                counts,
                ifunc: ifunc_routing,
                relr_ok: relr.enabled,
                relr_hint: relr.size_hint,
                has_dsos: !dsos.is_empty(),
                interp_inputs: opts.output.shared && has_inputs(outsecs, placements, b".interp"),
            },
            opts.output,
        )
    });
    let ifunc_sections = configure_ifunc_sections(
        outsecs,
        &iplt,
        ifunc_routing,
        opts.output.arch,
        opts.output.retpoline_plt,
    );
    // SPARC code reaches its GOT with a `sethi`/`add` of the distance from
    // the PC, which `sethi` zero-extends: the GOT must lie above the code,
    // with the writable data, even in a static image. So it does wherever
    // `--section-start` places a section, as in GNU ld's layout: a
    // read-only GOT ahead of a moved `.text` would stay at the image base,
    // out of the code's reach.
    let writable = dyn_info.is_some()
        || opts.output.arch == bald_elf_types::Arch::Sparc64
        || opts.output.placed_sections;
    let got_sec = configure_got_section(outsecs, &got, resolution, writable);

    Ok(DynShape {
        got,
        iplt,
        abs64_sites,
        global_flags,
        dyn_info,
        ifunc_sections,
        eh: Default::default(),
        eh_sec: None,
        eh_hdr_sec: None,
        got_sec,
    })
}

fn dynamic_sections_disabled(
    has_dsos: bool,
    shared: bool,
    pie: bool,
    script: Option<&bald_script_sections::Sections>,
) -> bool {
    let discarded_by_script = script.is_some_and(|script| {
        script.insert().is_none()
            && script.place(script.linker_file(), b".dynamic", SHF_ALLOC | SHF_WRITE)
                == Some(bald_script_sections::Place::Discard)
    });
    (!shared && !pie && !has_dsos) || discarded_by_script
}

/// Give a non-empty rebuilt `.eh_frame` its output section, and with
/// `hdr` the `.eh_frame_hdr` search table's. `--no-eh-frame-hdr` drops the
/// table and the PT_GNU_EH_FRAME segment that points at it, leaving
/// .eh_frame itself in place: an image that supplies its own unwinder does
/// not need the index, and the phdr count is keyed on the same Option.
pub fn attach_eh_frame(
    outsecs: &mut OutSecs,
    eh: &EhFrames,
    hdr: bool,
) -> (Option<OutputSectionId>, Option<OutputSectionId>) {
    if eh.frags.is_empty() {
        return (None, None);
    }
    let sec = outsecs.get_sec(b".eh_frame", SHF_ALLOC, SHT_PROGBITS);
    let osec = &mut outsecs.secs[sec.index()];
    let payload_alignment = 8;
    osec.size = eh.size;
    osec.set_generated_alignment(payload_alignment);
    if !hdr {
        return (Some(sec), None);
    }
    let table = outsecs.get_sec(b".eh_frame_hdr", SHF_ALLOC, SHT_PROGBITS);
    let osec = &mut outsecs.secs[table.index()];
    let payload_alignment = 4;
    // version/enc bytes (4) + eh_frame_ptr + fde_count (4) + table pairs.
    let width = if eh.wide_hdr { 8 } else { 4 };
    osec.size = 8 + width + eh.fde_count as u64 * 2 * width;
    osec.set_generated_alignment(payload_alignment);
    (Some(sec), Some(table))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn combined_dynamic_hashes_match_independent_hashes() {
        for name in [
            b"".as_slice(),
            b"main".as_slice(),
            b"_ZN4core3ptr42drop_in_place$LT$alloc..string..String$GT$".as_slice(),
        ] {
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args_elf::HashStyle::Both),
                (elf_hash(name), gnu_hash(name))
            );
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args_elf::HashStyle::Sysv),
                (elf_hash(name), 0)
            );
            assert_eq!(
                dynamic_symbol_hashes(name, bald_args_elf::HashStyle::Gnu),
                (0, gnu_hash(name))
            );
        }
    }
}
