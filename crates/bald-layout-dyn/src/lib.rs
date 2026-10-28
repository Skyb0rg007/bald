use bald_eh_frame_types::{EhFrames};
use bald_got_types::GotTable;
mod sections;
use anyhow::Result;
use bald_elf_types::{SHF_ALLOC, SHT_PROGBITS};
use bald_input_types::{DsoId, FileRef, SectionRelocationId};
use bald_layout_dyn_got::{IfuncRouting, configure_got_section, configure_ifunc_sections};
use bald_layout_dyn_inputs::{inputs, relocations};
use bald_layout_dyn_scan::{ScanOptions, ScanPre};
use bald_layout_dyn_select::SelectionOptions;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::{OutSecs};
use bald_layout_types::{DynInfo, DynamicMetadata, GlobalSet, IfuncSections, IpltTable};
use inputs::DynamicInputs;
use relocations::{
    count_abs64_dynamic_relocations, count_got_relative_relocations, finalize_global_flags,
};
use sections::{DynamicSectionPlan, configure_dynamic_sections};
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
    pub noinhibit_exec: bool,
    pub force_dynamic: bool,
    pub arch: bald_elf_types::Arch,
    pub lld: bool,
    pub shared: bool,
    pub pie: bool,
    pub interp: &'a str,
    pub pie_loader: bool,
    pub hash_style: bald_args_elf::HashStyle,
    pub android_relr_tags: bool,
    pub android_packed_relocs: bool,
    pub legacy_rpath: bool,
    pub mark_plt: bool,
    pub arm_long_plt: bool,
    pub arm_thumb: bool,
    pub ppc64_power10_stubs: bool,
    pub init: Option<&'a str>,
    pub fini: Option<&'a str>,
    pub bind_now: bool,
    pub symbolic: bool,
    pub dt_flags_1: u64,
    pub gnu_flags_1: u64,
    pub dt_flags: u64,
    pub text: bool,
    pub rodynamic: bool,
    pub ibt_plt: bool,
    pub pac_plt: bool,
    pub retpoline_plt: bool,
    pub spare_dynamic_tags: u64,
    /// DT_AARCH64_MEMTAG_MODE, HEAP and STACK values.
    pub memtag: Option<[bool; 3]>,
    pub placed_sections: bool,
}
/// Everything phase 2 decides.
#[derive(Clone)]
pub struct DynShape {
    pub got: GotTable,
    pub iplt: IpltTable,
    /// Per-file (section, relocation) abs64 sites, reused by emitters instead of re-streaming relocations.
    pub abs64_sites: Vec<Vec<SectionRelocationId>>,
    pub auth_data_sites: Option<Box<bald_layout_types::AuthDataSites>>,
    pub global_flags: Vec<u8>,
    pub dyn_info: Option<DynInfo>,
    pub ifunc_sections: Option<IfuncSections>,
    pub eh: EhFrames,
    pub eh_sec: Option<OutputSectionId>,
    pub eh_hdr_sec: Option<OutputSectionId>,
    pub got_sec: Option<OutputSectionId>,
}
impl DynShape {
    /// Rebuild a reused shape only when deletions change its RELR partition.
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
    /// Copy the shape for another address assignment.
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
            auth_data_sites: self.auth_data_sites.clone(),
            global_flags: self.global_flags.clone(),
            dyn_info: self.dyn_info.clone(),
            ifunc_sections: self.ifunc_sections,
            eh: EhFrames {
                frags,
                plt_unwind: self.eh.plt_unwind.clone(),
                size: self.eh.size,
                fde_count: self.eh.fde_count,
                header_count: self.eh.header_count,
                header_check: self.eh.header_check,
                rewrites: self.eh.rewrites.clone(),
                base: self.eh.base,
                unsorted: self.eh.unsorted.clone(),
                wide_hdr: self.eh.wide_hdr,
                omit_hdr: self.eh.omit_hdr,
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
    /// Opt-in RELR; GLIBC_ABI_DT_RELR needs another version to already require this libc.
    fn determine(
        dsos: &[bald_dynamic::SharedObject],
        pack_relative_relocs: bool,
        pic: bool,
        size_hint: u64,
    ) -> Self {
        let enabled = pack_relative_relocs && pic;
        let provider = enabled
            .then(|| dsos.iter().position(|dso| dso.provides_relr_ver))
            .flatten()
            .map(DsoId::from_usize_unchecked);
        Self {
            provider,
            enabled,
            size_hint,
        }
    }
}
/// Own preemption state once, preserving absence of dynamic metadata.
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
/// Whether an output has inputs, including deferred `bald_layout_bin::hosted` contents.
fn has_inputs(outsecs: &OutSecs, placements: &[&mut [Placement]], name: &[u8]) -> bool {
    let Some(&section) = outsecs.by_name.get(name) else {
        return false;
    };
    outsecs.secs[section].size > 0
        || placements.iter().any(|file| {
            file.iter()
                .any(|p| p.out_sec.output_section() == Some(section))
        })
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic layout consumes independent narrow phase inputs"
)]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn build_dynamic_shape(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    mut access: bald_layout_dyn_version_nodes::ResolutionAccess<'_, '_>,
    outsecs: &mut OutSecs,
    placements: &[&mut [Placement]],
    opts: DynamicOptions<'_>,
    relr_size_hint: u64,
    auth_hints: bald_aarch64_auth_relr::Hints,
    pre: Option<ScanPre>,
    deletions: &Deletions,
) -> Result<DynShape> {
    let pic = opts.output.pie || opts.output.shared;
    let relr = RelrPolicy::determine(dsos, opts.pack_relative_relocs, pic, relr_size_hint);
    let DynamicInputs {
        direct_sites,
        mut exports,
        dso_name_globals,
        library_exports,
        export_node,
        mut explicit_ver,
        mut preemptible,
        mut global_flags,
        mut got,
        iplt,
        import_flags,
        mut import_order,
        naked_dynamic_imports,
        mut abs64_sites,
        auth_data_sites,
        notoc_plt,
        toc_base,
    } = inputs::collect(
        files,
        dsos,
        access.get(),
        outsecs,
        placements,
        opts.scan,
        pre,
    )?;
    let auth_records = if let Some(sites) = auth_data_sites.as_deref() {
        bald_pauth_data::count(
            bald_pauth_data::Binding {
                files,
                resolution: access.get(),
                global_flags: &global_flags,
                preemptible: &preemptible,
            },
            sites,
            &outsecs.secs,
            placements,
        )?
        .total
            != 0
    } else {
        false
    };
    let auth_got_records =
        bald_aarch64_pauth_got::requires_dynamic(&got, access.get(), files, &global_flags);
    let dynamic = if !auth_records
        && !auth_got_records
        && dsos.is_empty()
        && !opts.output.pie_loader
        && !opts.output.force_dynamic
        && !opts.output.shared
        && !opts.output.pie
    {
        DynamicMetadataState::Disabled(preemptible)
    } else {
        let mut selection = bald_layout_dyn_select::select_dynamic_inputs(
            files,
            dsos,
            access.get(),
            opts.selection,
            &import_flags,
            &import_order,
            &naked_dynamic_imports,
        )?;
        bald_layout_dyn_inputs::sizes::settle(
            opts.output.arch,
            files,
            access.get(),
            &selection,
            (&import_flags, &mut import_order),
            &mut global_flags,
            &mut abs64_sites,
        )?;
        if opts.scan.prepare.dynamic_undefined_weak == Some(false) {
            bald_layout_dyn_inputs::weak::localize(
                access.get(),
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
            access.get(),
            &opts.scan.prepare,
            (&selection.used_dsos, placements),
        )?;
        bald_layout_dyn_scan::drop_unneeded_exports(
            files,
            dsos,
            access.get(),
            &opts.scan.prepare,
            &selection.used_dsos,
            (&mut exports, library_exports),
            &mut explicit_ver,
        );
        access.finish(
            files,
            bald_layout_dyn_version_nodes::NodeTables {
                exports: &mut exports,
                versions: &mut explicit_ver,
                global_flags: &mut global_flags,
                preemptible: &mut preemptible,
                selection: &mut selection,
                import_order: &mut import_order,
            },
        )?;
        let mut metadata =
            bald_layout_dyn_info::build_dyn_info(bald_layout_dyn_info::DynInfoRequest {
                direct_sites,
                files,
                dsos,
                resolution: access.get(),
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
        // GNU's last as-needed library may leave a fully static executable.
        if metadata.needed_off.is_empty()
            && !opts.output.lld
            && !opts.output.shared
            && !opts.output.pie
            && !opts.output.pie_loader
            && !opts.output.force_dynamic
            && !auth_records
            && !auth_got_records
        {
            DynamicMetadataState::Disabled(metadata.preemptible)
        } else {
            DynamicMetadataState::Enabled(metadata)
        }
    };
    // Only canonical PLT addresses slide with the image; ELFv2 uses a TOC-independent twin.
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
        access.get(),
        base_relative_dynamic,
        dynamic.preemptible(),
        &mut global_flags,
    );
    if !opts.output.lld
        && import_order.iter().any(|g| import_flags[g].size())
        && dynamic
            .metadata()
            .is_some_and(|m| !m.copies.is_empty() || m.canonical_plts.iter().next().is_some())
    {
        bald_layout_dyn_inputs::sizes::local_definitions(
            opts.output.arch,
            files,
            access.get(),
            &global_flags,
            &mut abs64_sites,
        )?;
    }
    let count_absolute = if opts.script.is_some() {
        count_abs64_dynamic_relocations::<true>
    } else {
        count_abs64_dynamic_relocations::<false>
    };
    let mut counts = count_absolute(
        files,
        access.get(),
        dynamic.metadata().is_some(),
        dynamic.preemptible(),
        &global_flags,
        &abs64_sites,
        pic,
        relr.enabled.then(|| opts.output.arch.word_size()),
        (&outsecs.secs, placements),
        (opts.output.arch, opts.output.lld, &iplt),
        deletions,
    )?;
    if let Some(sites) = auth_data_sites.as_deref() {
        let authenticated = bald_pauth_data::count(
            bald_pauth_data::Binding {
                files,
                resolution: access.get(),
                global_flags: &global_flags,
                preemptible: dynamic.preemptible(),
            },
            sites,
            &outsecs.secs,
            placements,
        )?;
        counts.symbolic += authenticated.total;
        counts.first_textrel = counts.first_textrel.or(authenticated.first_textrel);
    }
    if opts.output.text
        && dynamic.metadata().is_some()
        && let Err(error) =
            relocations::refuse_textrel(files, counts.first_textrel, opts.output.arch)
    {
        bald_elf_error_policy::report(
            opts.info.diagnostics.filter(|_| opts.output.noinhibit_exec),
            opts.output.lld,
            error,
        )?;
        if opts.output.lld && opts.output.arch == bald_elf_types::Arch::X86_64 {
            counts = relocations::without_textrel(
                files,
                access.get(),
                true,
                dynamic.preemptible(),
                &global_flags,
                &mut abs64_sites,
                pic,
                relr.enabled.then(|| opts.output.arch.word_size()),
                (&outsecs.secs, placements),
                opts.output.arch,
                deletions,
                opts.script.is_some(),
            )?;
        }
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
    // GNU excludes a library's PREINIT_ARRAY; LLD retains it.
    if opts.output.shared
        && !opts.output.lld
        && outsecs
            .by_name
            .get(b".preinit_array".as_slice())
            .is_some_and(|&s| outsecs.secs[s].size != 0)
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
    let mut dyn_info = dynamic.into_metadata().map(|metadata| {
        if opts.output.arch.is_arm() && !opts.output.lld {
            got.prepend(metadata.plt_syms.len() as u64 * got.word);
        }
        configure_dynamic_sections(
            metadata,
            outsecs,
            access.get(),
            &got,
            &iplt,
            DynamicSectionPlan {
                files,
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
    if let Some(info) = dyn_info.as_mut() {
        bald_pauth_relr::configure(
            outsecs,
            info,
            opts.script,
            opts.pack_relative_relocs
                && (auth_data_sites.is_some() || !got.authenticated().is_empty()),
            auth_hints,
        )?;
    }
    let ifunc_sections = configure_ifunc_sections(
        outsecs,
        &iplt,
        ifunc_routing,
        opts.output.arch,
        opts.output.retpoline_plt,
        opts.output.pac_plt,
    );
    // SPARC's zero-extended PC-relative GOT loads need the table above code.
    // Moved sections and GNU replacing scripts also put static GOTs with
    // writable orphans, preserving reach and the script's storage class.
    let writable = dyn_info.is_some()
        || opts.output.arch == bald_elf_types::Arch::Sparc64
        || opts.output.placed_sections
        || opts.script.is_some_and(|script| script.insert().is_none());
    let got_sec = configure_got_section(outsecs, &got, access.get(), writable, toc_base);
    if dyn_info.is_none()
        && got_sec.is_some()
        && (opts.script.is_some() || access.get().lookup(b"_GLOBAL_OFFSET_TABLE_").is_some())
    {
        bald_layout_dyn_plt::configure_reserved_got_plt(outsecs, opts.output.arch, opts.script);
    }
    Ok(DynShape {
        got,
        iplt,
        abs64_sites,
        auth_data_sites,
        global_flags,
        dyn_info,
        ifunc_sections,
        eh: Default::default(),
        eh_sec: None,
        eh_hdr_sec: None,
        got_sec,
    })
}
/// Place frames, and with `hdr`, their search table and PT_GNU_EH_FRAME.
pub fn attach_eh_frame(
    outsecs: &mut OutSecs,
    eh: &EhFrames,
    hdr: bool,
) -> (Option<OutputSectionId>, Option<OutputSectionId>) {
    if eh.size == 0 {
        return (None, None);
    }
    let sec = outsecs.get_sec(b".eh_frame", SHF_ALLOC, SHT_PROGBITS);
    let osec = &mut outsecs.secs[sec];
    let payload_alignment = 8;
    osec.size = eh.size;
    osec.set_generated_alignment(payload_alignment);
    if !hdr || eh.omit_hdr || eh.frags.is_empty() {
        return (Some(sec), None);
    }
    let table = outsecs.get_sec(b".eh_frame_hdr", SHF_ALLOC, SHT_PROGBITS);
    let osec = &mut outsecs.secs[table];
    let payload_alignment = 4;
    // version/enc bytes (4) + eh_frame_ptr + fde_count (4) + table pairs.
    let width = if eh.wide_hdr { 8 } else { 4 };
    osec.size = 8 + width + eh.header_count.unwrap_or(eh.fde_count) as u64 * 2 * width;
    osec.set_generated_alignment(payload_alignment);
    (Some(sec), Some(table))
}
