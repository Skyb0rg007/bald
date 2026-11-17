use bald_got_types::GotTable;
use bald_layout_dyn_options::DynamicOptions;
use bald_layout_dyn_plt::configure_reserved_got_plt;
use bald_layout_gnu_got_exports::objects;
use bald_layout_import_flags::finalize::finalize_global_flags;
use bald_reloc::BaseRelativeDynamic;
mod sections;
use anyhow::Result;
use bald_input_types::{DsoId, FileRef, SectionFold, SectionRelocationId};
use bald_layout_dyn_got::count_got_relative_relocations;
use bald_layout_dyn_got::{IfuncRouting, configure_got_section, configure_ifunc_sections};
use bald_layout_dyn_inputs::{inputs, relocations};
use bald_layout_dyn_scan::ScanPre;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_placement::{Deletions, Placement};
use bald_layout_script_types::{EhFrames, OutSecs};
use bald_layout_types::{DynInfo, DynamicMetadata, GlobalSet, IfuncSections, IpltTable};
use inputs::DynamicInputs;
use relocations::count_abs64_dynamic_relocations;
use sections::{DynamicSectionPlan, configure_dynamic_sections};
#[derive(Clone)]
pub struct DynShape {
    provide_overrides: Vec<bald_resolve_defsym::provides::Decision>,
    pub got: std::sync::Arc<GotTable>,
    pub iplt: IpltTable,
    pub abs64_sites: std::sync::Arc<Vec<Vec<SectionRelocationId>>>,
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
    pub fn settle_provides(&self, resolution: &mut bald_resolve_types::Resolution<'_>) {
        if self.provide_overrides.is_empty() {
            return;
        }
        if let bald_resolve_types::ProvideActivation::Overrides(names) = &mut resolution.active_script_provides {
            for decision in &self.provide_overrides {
                let global = &mut resolution.globals[decision.global.index()];
                names.insert(global.name(), decision.active);
                if decision.conditional {
                    use bald_resolve_types::{Definition, RANK_STRONG, RANK_UNDEF};
                    if decision.active && matches!(global.def, Definition::WeakUndef | Definition::DeferredUndef) {
                        global.def = Definition::LinkerDefined;
                        global.rank = RANK_STRONG;
                    } else if !decision.active && matches!(global.def, Definition::LinkerDefined) {
                        global.def = Definition::WeakUndef;
                        global.rank = RANK_UNDEF;
                        global.value = bald_input_types::SymbolValue::ZERO;
                    }
                }
            }
        }
    }
    pub fn can_rebin(&self, files: &[FileRef], deletions: &Deletions, word: u64) -> Result<bool> {
        if self.dyn_info.as_ref().is_none_or(|info| info.layout.relr_dyn_sec.is_none()) {
            return Ok(true);
        }
        Ok(!bald_reloc::relr_packability_changed(files, &self.abs64_sites, deletions, word)?)
    }
    pub fn duplicate(&self) -> Self {
        Self {
            provide_overrides: self.provide_overrides.clone(),
            got: self.got.clone(),
            iplt: self.iplt.clone(),
            abs64_sites: self.abs64_sites.clone(),
            auth_data_sites: self.auth_data_sites.clone(),
            global_flags: self.global_flags.clone(),
            dyn_info: self.dyn_info.clone(),
            ifunc_sections: self.ifunc_sections,
            eh: self.eh.clone(),
            eh_sec: self.eh_sec,
            eh_hdr_sec: self.eh_hdr_sec,
            got_sec: self.got_sec,
        }
    }
}
/// Effective RELR emission and the optional glibc loader requirement.
struct RelrPolicy {
    provider: Option<DsoId>,
    enabled: bool,
    size_hint: u64,
}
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
#[expect(clippy::too_many_arguments, reason = "dynamic layout consumes independent narrow phase inputs")]
#[expect(clippy::wildcard_enum_match_arm)]
pub fn build_dynamic_shape(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    mut access: bald_layout_dyn_version_nodes::ResolutionAccess<'_, '_>,
    outsecs: &mut OutSecs,
    script_plans: &mut [bald_layout_script_types::ScriptSecPlan],
    (placements, folds): (&[&mut [Placement]], &[SectionFold]),
    opts: DynamicOptions<'_>,
    relr_size_hint: u64,
    auth_hints: bald_aarch64_auth_relr::Hints,
    absolute_hint: Option<&[u64]>,
    pre: Option<ScanPre>,
    deletions: &Deletions,
) -> Result<DynShape> {
    let pic = opts.output.pie || opts.output.shared;
    let relr = RelrPolicy {
        enabled: opts.pack_relative_relocs && pic,
        provider: (opts.pack_relative_relocs && opts.pack_relative_relocs_glibc && (pic || opts.output.lld))
            .then(|| dsos.iter().position(|dso| dso.provides_relr_ver))
            .flatten()
            .map(DsoId::from_usize_unchecked),
        size_hint: relr_size_hint,
    };
    let DynamicInputs {
        gnu_hidden_calls,
        direct_sites,
        mut exports,
        dso_name_globals,
        library_exports,
        export_node,
        mut explicit_ver,
        mut preemptible,
        mut global_flags,
        mut got,
        gnu_relaxed_got,
        iplt,
        import_flags,
        mut import_order,
        naked_dynamic_imports,
        mut abs64_sites,
        auth_data_sites,
        has_pc_relative_imports,
        notoc_plt,
        toc_base,
    } = inputs::collect(files, dsos, access.get(), outsecs, (placements, folds), opts.scan, pre)?;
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
    let auth_got_records = bald_aarch64_pauth_got::requires_dynamic(&got, access.get(), files, &global_flags);
    let mut provide_overrides = Vec::new();
    let dynamic = if !auth_records
        && !auth_got_records
        && !opts.output.pie_loader
        && !opts.output.force_dynamic
        && dsos.is_empty()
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
        if !opts.output.lld {
            provide_overrides = bald_resolve_defsym::provides::retained(
                access.get(),
                opts.script,
                dsos,
                &selection.retained_dsos,
                &opts.scan.prepare.needed.libraries,
                opts.selection.script_facts,
            );
        }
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
            bald_layout_dyn_inputs::weak::localize(access.get(), &mut selection, &mut import_order, &mut global_flags);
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
            (files, dsos),
            access.get(),
            &opts.scan.prepare,
            &selection.used_dsos,
            (&mut exports, library_exports),
            &mut explicit_ver,
            (&mut preemptible, &mut global_flags, &mut import_order),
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
        let mut metadata = bald_layout_dyn_info::build_dyn_info(bald_layout_dyn_info::DynInfoRequest {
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
        objects::bind(files, access.get(), &mut got, &mut metadata, !opts.output.pie, gnu_relaxed_got.as_deref());
        metadata.ppc64_multi_toc = notoc_plt;
        metadata.gnu_hidden_calls = gnu_hidden_calls;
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
    let address_plts = bald_layout_dyn_got::address_plts((opts.output.arch, !pic), dynamic.metadata(), &import_flags);
    let base_relative_dynamic = dynamic.metadata().map(|info| BaseRelativeDynamic {
        preemptible: &info.preemptible,
        shared: info.shared,
        plt_map: match opts.output.arch {
            bald_elf_types::Arch::Ppc64 | bald_elf_types::Arch::Ppc64Be | bald_elf_types::Arch::Ppc64V1 => {
                &address_plts
            }
            arch if bald_reloc::plain_plts(arch) => &address_plts,
            _ => &info.plt_map,
        },
        copies: &info.copies,
    });
    finalize_global_flags(files, access.get(), base_relative_dynamic, dynamic.preemptible(), &mut global_flags);
    bald_layout_dyn_got::keep_fixed_absolute_got(
        access.get(),
        &mut global_flags,
        opts.output.arch,
        opts.output.lld,
        relr.enabled,
    );
    if opts.output.lld
        && opts.output.pie
        && opts.output.text
        && !opts.output.shared
        && dynamic.metadata().is_some_and(|m| !m.copies.is_empty() || m.canonical_plts.iter().next().is_some())
    {
        bald_layout_dyn_inputs::sizes::readonly_imports(files, access.get(), &global_flags, &mut abs64_sites)?;
    }
    if !opts.output.lld
        && dynamic.metadata().is_some_and(|m| !m.copies.is_empty() || m.canonical_plts.iter().next().is_some())
        && (has_pc_relative_imports || import_order.iter().any(|g| import_flags[g].size()))
    {
        bald_layout_dyn_inputs::sizes::local_definitions(
            opts.output.arch,
            files,
            access.get(),
            &global_flags,
            &mut abs64_sites,
        )?;
    }
    let tags = bald_aarch64_memtag::relocations::Tags::new(
        files,
        access.get(),
        relr.enabled && opts.output.memtag.is_some() && dynamic.metadata().is_some(),
    )?;
    let count_absolute = match (opts.script.is_some(), !tags.is_empty()) {
        (true, true) => count_abs64_dynamic_relocations::<true, true>,
        (true, false) => count_abs64_dynamic_relocations::<true, false>,
        (false, true) => count_abs64_dynamic_relocations::<false, true>,
        (false, false) => count_abs64_dynamic_relocations::<false, false>,
    };
    let mut counts = count_absolute(
        files,
        access.get(),
        dynamic.metadata().is_some(),
        dynamic.preemptible(),
        (&global_flags, &iplt),
        &abs64_sites,
        pic,
        relr.enabled.then(|| opts.output.arch.word_size()),
        (&outsecs.secs, placements),
        (opts.output.arch, opts.output.lld),
        deletions,
        &tags,
        absolute_hint,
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
            bald_layout_dynamic_inputs::diagnostics::refuse_textrel(files, counts.first_textrel, opts.output.arch)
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
                (&global_flags, &iplt),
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
    let got_imports = dynamic.metadata().map(|metadata| metadata.glob_dat.as_slice());
    let got_relative = count_got_relative_relocations(files, got_imports, &global_flags, &got, pic);
    counts.relative += got_relative;
    if relr.enabled && opts.output.arch.is_aarch64() {
        for &(entry, _) in &got.entries {
            let Some((target, _)) = got.address_entry(entry) else { continue };
            let tagged = match target {
                bald_got_types::GotTarget::Local(file, sym) => {
                    tags.size(files, access.get(), bald_input_types::InputSymbolId::new(file, sym)).is_some()
                }
                bald_got_types::GotTarget::Global(global) => {
                    global_flags[global.index()] & bald_reloc_scan::GF_BASE_REL != 0
                        && !dynamic.metadata().is_some_and(|metadata| metadata.glob_dat.contains(&global))
                        && tags.global_size(files, access.get(), global).is_some()
                }
            };
            counts.relative_unpackable += u64::from(tagged);
        }
    }
    let (ifunc_relative, ifunc_symbolic) = bald_layout_dyn_got::count_ifunc_got_relocations(
        opts.output.arch,
        files,
        (&global_flags, &iplt),
        &got,
        got_imports,
    );
    counts.relative -= if pic { ifunc_relative } else { 0 };
    counts.symbolic += ifunc_symbolic;
    if opts.output.shared
        && !opts.output.lld
        && outsecs.by_name.get(b".preinit_array".as_slice()).is_some_and(|&s| outsecs.secs[s].size != 0)
    {
        anyhow::bail!(".preinit_array section is not allowed in DSO");
    }
    let ifunc_routing = IfuncRouting::new(
        dynamic.metadata().is_some(),
        opts.output.shared,
        !dsos.is_empty(),
        dynamic.metadata().is_some_and(|metadata| !metadata.plt_syms.is_empty())
            || !opts.output.bind_now
                && bald_tlsdesc::count(&got, opts.output.arch, opts.output.lld, opts.output.shared) != 0,
        opts.output.arch,
        opts.output.lld && opts.output.android_packed_relocs,
    );
    let mut dyn_info = dynamic
        .into_metadata()
        .map(|metadata| {
            if opts.output.arch.is_arm() && !opts.output.lld {
                got.prepend(metadata.plt_syms.len() as u64 * got.word);
            }
            configure_dynamic_sections(
                metadata,
                outsecs,
                access.get(),
                &mut got,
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
                    interp_inputs: opts.output.shared
                        && bald_layout_dyn_init::interpreter_has_inputs(outsecs, placements),
                },
                opts.output,
            )
        })
        .transpose()?;
    if opts.output.memtag.is_some()
        && opts.output.arch.is_aarch64()
        && let Some(info) = dyn_info.as_mut()
    {
        info.layout.memtag_globals = bald_aarch64_memtag::configure(files, access.get(), placements, outsecs)?;
        if info.layout.memtag_globals.is_some() {
            info.layout.dyn_count += 2;
            outsecs.secs[info.layout.dynamic_sec].size += 32;
        }
    }
    let deferred_discard = script_plans.iter().any(|p| {
        p.items.iter().any(|i| {
            matches!(
                i,
                bald_layout_script_types::ScriptItem::RelocationSlot { .. }
                    | bald_layout_script_types::ScriptItem::ClassSlot { .. }
            )
        })
    });
    if !deferred_discard && let Some(info) = dyn_info.as_mut() {
        bald_layout_dynamic_discard::apply(opts.script, &mut outsecs.secs, &mut info.layout);
    }
    if dyn_info.is_none() {
        bald_layout_dyn_init::configure_static_interpreter(
            outsecs,
            opts.output.lld && opts.output.interp_given && !opts.output.shared,
            opts.output.interp,
            opts.script,
        );
    }
    if let Some(info) = dyn_info.as_mut() {
        bald_pauth_relr::configure(
            outsecs,
            info,
            opts.script,
            opts.pack_relative_relocs && (auth_data_sites.is_some() || !got.authenticated().is_empty()),
            auth_hints,
        )?;
    }
    let ifunc_sections = configure_ifunc_sections(
        outsecs,
        &iplt,
        ifunc_routing,
        opts.output.arch,
        opts.output.lld,
        opts.output.retpoline_plt,
        opts.output.ibt_plt,
        opts.output.pac_plt,
        opts.script.is_some_and(|script| !script.default_precedes && script.insert().is_none()),
    );
    if opts.output.arch == bald_elf_types::Arch::X86_64
        && let Some(section) = ifunc_sections.and_then(|sections| sections.rela_iplt)
    {
        let words = bald_layout_dyn_got::static_ifunc::static_ifunc_words(
            files,
            access.get(),
            &global_flags,
            &iplt,
            &abs64_sites,
        )?;
        outsecs.secs[section].size += words * opts.output.arch.reloc_entry_size();
    }
    let writable = dyn_info.is_some()
        || opts.output.arch.is_arm()
        || opts.output.arch.is_aarch64()
        || opts.output.arch.is_loongarch()
        || opts.output.arch == bald_elf_types::Arch::Sparc64
        || opts.output.placed_sections
        || matches!(opts.script, Some(s) if !opts.output.lld || s.insert().is_none());
    // LLD keeps empty address-GOT alignment; GNU drops it like the TLS-only GOT.
    let got_sec = if (!opts.output.lld || got.no_relaxable_addresses)
        && bald_layout_dyn_got::tls_only_empty_got(
            files,
            &got,
            access.get(),
            (opts.output.arch, dyn_info.is_none()),
            |fi, si| placements[fi][si].out_sec.output_section().is_some(),
        )? {
        None
    } else {
        configure_got_section(
            outsecs,
            &got,
            access.get(),
            writable,
            toc_base,
            !opts.output.lld && dyn_info.is_some() && (opts.output.arch.is_aarch64() || opts.output.arch.is_riscv()),
        )
    };
    // LLD can discard an empty TLS-only .got while its named GOT base still requires the independent reserved .got.plt words.
    if dyn_info.is_none()
        && (got_sec.is_some() || opts.output.lld && access.get().lookup(b"_GLOBAL_OFFSET_TABLE_").is_some())
        && (!opts.output.lld && opts.output.arch.is_riscv()
            || !opts.output.lld && opts.script.is_some()
            || access.get().lookup(b"_GLOBAL_OFFSET_TABLE_").is_some())
    {
        configure_reserved_got_plt(outsecs, opts.output.arch, !opts.output.lld, opts.script);
    }
    if opts.script.is_some()
        && !opts.output.lld
        && let Some(info) = dyn_info.as_mut()
    {
        let got_counts = if !got.authenticated().is_empty() || relr.enabled && info.layout.memtag_globals.is_some() {
            (0, 0)
        } else {
            let relative = if relr.enabled { 0 } else { got_relative - if pic { ifunc_relative } else { 0 } };
            let tls = bald_layout_dyn_got::count_tls_relocations(
                &got,
                opts.output.shared,
                (opts.output.shared || info.layout.interp_sec.is_some())
                    && bald_got_types::tls::own_module_dynamic(
                        opts.output.arch,
                        opts.output.lld,
                        opts.output.shared,
                        opts.output.pie,
                    ),
                |target| {
                    matches!(target, bald_got_types::GotTarget::Global(g)
                        if global_flags[g.index()] & bald_reloc_scan::GF_INTERPOSABLE != 0)
                },
            );
            let tls = tls - info.layout.tlsdesc.as_ref().map_or(0, |plan| plan.count);
            (relative + got.import_slot_count(&info.metadata.glob_dat) as u64 + tls + ifunc_symbolic, relative)
        };
        bald_layout_dyn_claims::configure(
            opts.script,
            files,
            access.get(),
            outsecs,
            script_plans,
            info,
            bald_layout_dyn_claims::Context {
                arch: opts.output.arch,
                lld: opts.output.lld,
                pic,
                relr_word: relr.enabled.then(|| opts.output.arch.word_size()),
                placements,
                sites: &abs64_sites,
                auth: auth_data_sites.as_deref(),
                global_flags: &global_flags,
                iplt: &iplt,
                deletions,
                got_counts,
                addresses: absolute_hint,
            },
        )?;
    }
    if deferred_discard && let Some(info) = dyn_info.as_mut() {
        bald_layout_dynamic_discard::apply(opts.script, &mut outsecs.secs, &mut info.layout);
        if info.layout.rela_dyn_sec.is_none() {
            info.layout.relacount = 0;
        }
    }
    if !opts.output.lld
        && let (Some(script), Some(info)) = (opts.script, dyn_info.as_ref())
    {
        bald_layout_dyn_claims::combine_orphan_relocations(script, outsecs, info, script_plans);
    }
    Ok(DynShape {
        provide_overrides,
        got: std::sync::Arc::new(got),
        iplt,
        abs64_sites: std::sync::Arc::new(abs64_sites),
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
