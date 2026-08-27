//! Layout phase 2: dynamic symbol selection, relocation demand, and synthetic
//! section sizing.

mod inputs;
mod relocations;
mod sections;

use anyhow::Result;

use bald_elf::{SHF_ALLOC, SHF_WRITE};
#[cfg(test)]
use bald_elf::{elf_hash, gnu_hash};
use bald_input_types::{DsoId, FileRef, SectionRelocationId};
#[cfg(test)]
use bald_layout_dyn_common::dynamic_symbol_hashes;
use bald_layout_dyn_scan::ScanPre;
use bald_layout_merge_types::OutputSectionId;
use bald_layout_options::Options;
use bald_layout_script_types::{EhFrames, OutSecs};
use bald_layout_types::{DynInfo, GotTable, IfuncSections, IpltTable, Placement};
use bald_resolve_types::Resolution;

use inputs::DynamicInputs;
use relocations::{
    count_abs64_dynamic_relocations, count_got_relative_relocations, finalize_global_flags,
};
use sections::{
    DynamicSectionOptions, DynamicSectionPlan, IfuncRouting, configure_dynamic_sections,
    configure_got_section, configure_ifunc_sections,
};

/// Everything phase 2 decides.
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
            .map(DsoId::from_usize);
        Self {
            provider,
            enabled: pack_relative_relocs && pic && (!needs_marker || provider.is_some()),
            size_hint,
        }
    }
}

#[expect(
    clippy::too_many_arguments,
    reason = "dynamic layout consumes eight independent narrow phase inputs"
)]
pub fn build_dynamic_shape(
    files: &[FileRef],
    dsos: &[bald_dynamic::SharedObject],
    resolution: &Resolution,
    outsecs: &mut OutSecs,
    placements: &[&mut [Placement]],
    opts: &Options,
    relr_size_hint: u64,
    pre: Option<ScanPre>,
) -> Result<DynShape> {
    let pic = opts.pie || opts.shared;
    let relr = RelrPolicy::determine(
        dsos,
        opts.pack_relative_relocs,
        opts.shared,
        pic,
        relr_size_hint,
    );
    let scan_options = bald_layout_dyn_scan::ScanOptions {
        arch: opts.arch,
        pie: opts.pie,
        prepare: bald_layout_dyn_scan::ScanPrepareOptions {
            shared: opts.shared,
            export_dynamic: opts.export_dynamic,
            version_script: opts.version_script,
            dynamic_list: opts.dynamic_list,
            dynamic_list_symbolic: opts.dynamic_list_symbolic,
            dynamic_data: opts.dynamic_data,
            no_undefined_version: opts.no_undefined_version,
            bsymbolic: opts.bsymbolic,
            exclude_libs: opts.exclude_libs,
            excluded_lto_symbols: opts.excluded_lto_symbols,
        },
    };
    let DynamicInputs {
        exports,
        export_node,
        explicit_ver,
        preemptible,
        mut global_flags,
        got,
        iplt,
        import_flags,
        import_order,
        naked_dynamic_imports,
        abs64_sites,
    } = inputs::collect(
        files,
        dsos,
        resolution,
        outsecs,
        placements,
        scan_options,
        pre,
    )?;

    let mut dyn_info =
        if dynamic_sections_disabled(!dsos.is_empty(), opts.shared, opts.pie, opts.script) {
            None
        } else {
            let selection = bald_layout_dyn_select::select_dynamic_inputs(
                files,
                dsos,
                resolution,
                bald_layout_dyn_select::SelectionOptions {
                    order: bald_layout_dyn_select::InputOrder {
                        positional: opts.positional_input_order,
                        file_positions: opts.file_input_indices,
                        dso_positions: opts.dso_input_indices,
                    },
                    unresolved: bald_layout_dyn_select::UnresolvedPolicy {
                        shared: opts.shared,
                        no_undefined: opts.no_undefined,
                        unresolved: opts.unresolved,
                        allow_shlib_undefined: opts.allow_shlib_undefined,
                    },
                },
                &import_flags,
                &import_order,
                &naked_dynamic_imports,
            )?;
            Some(bald_layout_dyn_info::build_dyn_info(
                bald_layout_dyn_info::DynInfoRequest {
                    files,
                    dsos,
                    resolution,
                    outsecs,
                    options: bald_layout_dyn_info::DynInfoOptions {
                        arch: opts.arch,
                        shared: opts.shared,
                        export_dynamic: opts.export_dynamic,
                        hash_style: opts.hash_style,
                        soname: opts.soname,
                        output_basename: opts.output_basename,
                        rpath: opts.rpath,
                        audit: opts.audit.as_deref(),
                        depaudit: opts.depaudit.as_deref(),
                        filter: opts.filter,
                        auxiliary: opts.auxiliary,
                        version_script: opts.version_script,
                    },
                    import_flags: &import_flags,
                    import_order: &import_order,
                    exports,
                    export_node,
                    explicit_ver,
                    preemptible: &preemptible,
                    selection,
                    relr_provider: relr.provider,
                },
            )?)
        };

    let base_relative_dynamic = dyn_info
        .as_ref()
        .map(|info| bald_reloc::BaseRelativeDynamic {
            preemptible: &info.preemptible,
            shared: info.shared,
            plt_map: &info.plt_map,
            copies: &info.copies,
        });
    finalize_global_flags(
        files,
        resolution,
        base_relative_dynamic,
        &preemptible,
        &mut global_flags,
    );
    let mut counts = count_abs64_dynamic_relocations(
        files,
        resolution,
        dyn_info.is_some(),
        &preemptible,
        &global_flags,
        &abs64_sites,
        pic,
    )?;
    counts.relative += count_got_relative_relocations(
        files,
        dyn_info.as_ref().map(|info| info.glob_dat.as_slice()),
        &global_flags,
        &got,
        pic,
    );
    let ifunc_routing = IfuncRouting::new(dyn_info.is_some(), opts.shared, !dsos.is_empty());
    if let Some(info) = &mut dyn_info {
        configure_dynamic_sections(
            info,
            outsecs,
            resolution,
            &got,
            &iplt,
            DynamicSectionPlan {
                counts,
                ifunc: ifunc_routing,
                relr_ok: relr.enabled,
                relr_hint: relr.size_hint,
                has_dsos: !dsos.is_empty(),
            },
            DynamicSectionOptions {
                arch: opts.arch,
                shared: opts.shared,
                pie: opts.pie,
                interp: opts.interp,
                hash_style: opts.hash_style,
                android_relr_tags: opts.android_relr_tags,
                init: opts.init,
                fini: opts.fini,
                bind_now: opts.now && opts.relro,
                symbolic: opts.shared
                    && opts.bsymbolic == bald_args_elf::Bsymbolic::All
                    && opts.dynamic_list.is_none(),
                dt_flags_1: opts.dt_flags_1,
                dt_flags: opts.dt_flags,
                spare_dynamic_tags: opts.spare_dynamic_tags,
            },
        );
    }
    let ifunc_sections = configure_ifunc_sections(outsecs, &iplt, ifunc_routing, opts.arch);
    let got_sec = configure_got_section(outsecs, &got, resolution, dyn_info.is_some());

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
            && script.place("", b".dynamic", SHF_ALLOC | SHF_WRITE)
                == Some(bald_script_sections::Place::Discard)
    });
    (!shared && !pie && !has_dsos) || discarded_by_script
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
