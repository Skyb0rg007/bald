//! Translation of the root layout options into the options each layout
//! phase receives. Binning, the dynamic scan and address assignment never
//! see the unrelated configuration.

pub mod exports;
mod gnu_merge;
pub mod retry;

use bald_layout_options::Options;

/// Translate the root linker configuration at the orchestration boundary;
/// binning itself never receives the unrelated layout options.
pub fn bin_options<'a, 'opts>(opts: &'a Options<'opts>) -> bald_layout_bin_types::options::BinOptions<'a>
where
    'opts: 'a,
{
    let mut bin = bald_layout_bin_types::options::BinOptions {
        debug: bald_layout_bin_names::DebugOutput::new(
            opts.sections.strip_debug,
            opts.sections.omit_gnu_pubnames,
            opts.dynamic.lld_exports,
        )
        .with_gdb_only(opts.sections.strip_debug_gdb),
        mode: bald_layout_default_names::LinkMode::new(opts.image.relocatable, opts.dynamic.lld_exports)
            .with_shared(opts.image.shared)
            .with_merge_sections(opts.sections.merge_sections)
            .with_group_allocation(opts.script.force_group_allocation)
            .with_script_merge(gnu_merge::observed(opts.script.sections)),
        notes: bald_layout_bin_names::NotePolicy::new(
            if opts.image.relocatable {
                if opts.dynamic.lld_exports {
                    Some(false)
                } else {
                    // GNU partial links retain explicit executable input
                    // notes even with -z noexecstack.
                    opts.image.execstack.filter(|&exec| exec)
                }
            } else {
                opts.image.execstack
            },
            if opts.image.relocatable && opts.script.sections.is_some() {
                bald_layout_bin_names::SyntheticNotes::new(
                    opts.image.build_id.is_some(),
                    opts.image.package_metadata.is_some(),
                    // Only the older spelling writes a relocatable's note.
                    opts.image.memtag.note_bits(false).is_some(),
                    opts.image.cet.ibt
                        || opts.image.cet.shstk
                        || opts.image.cet.lam_u48
                        || opts.image.cet.lam_u57
                        || opts.image.cet.isa_level != 0
                        || opts.image.cet.indirect_extern_access == Some(true)
                        || opts.image.cet.force_bti
                        || opts.image.cet.pac_plt
                        || opts.image.cet.gcs == Some(true),
                )
            } else {
                bald_layout_bin_names::SyntheticNotes::default()
            },
        ),
        script: opts.script.sections,
        fragment: (!opts.image.relocatable).then_some(opts.symbols.section_ordering_script).flatten(),
        unique: opts.sections.unique.as_ref(),
        orphan_policy: bald_layout_orphan_diagnostics::CorePolicy::new(
            opts.sections.unique_orphans,
            opts.script.orphan_handling == bald_args_elf::OrphanHandling::Discard,
        ),
        incremental: opts.image.slots,
        page_size: opts.target.page_size,
        zero_to_bss: opts.sections.zero_to_bss,
        relocatable_merge_sections: opts.sections.relocatable_merge_sections,
        keep_text_section_prefix: opts.image.control.keep_text_section_prefix,
    };
    if let Some(fragment) = bin.fragment {
        let naming = bin.naming();
        // Prove once for the link, never once per file or input section.
        // EM_NONE objects and both CRT/non-CRT name policies must agree too.
        let same = !naming.replacing_script
            && fragment.commands().iter().all(|command| {
                command.output().is_some_and(|output| {
                    output.body.iter().all(|command| {
                        command.input().is_none_or(|spec| {
                            !spec.common
                                && spec.sections.iter().all(|pattern| {
                                    match pattern.exact_name() {
                                        Some(name) => [0, opts.target.arch.e_machine()].into_iter().all(|machine| {
                                            ["module.o", "crtbegin.o"].into_iter().all(|file| {
                                                bald_layout_bin_names::default_orphan_name(file, machine, name, naming)
                                                    == output.name.as_bytes()
                                            })
                                        }),
                                        // Every glob with this literal prefix stays in the text family.
                                        None => {
                                            !naming.keep_text_prefix
                                                && output.name.as_bytes() == b".text"
                                                && pattern.expression_bytes().starts_with(b".text.")
                                        }
                                    }
                                })
                        })
                    })
                })
            });
        if same {
            bin.fragment = None;
        }
    }
    bin
}

pub fn bin_finish_options<'opts>(opts: &'opts Options<'opts>) -> bald_layout_bin::BinFinishOptions<'opts> {
    bald_layout_bin::BinFinishOptions {
        linker_version: opts.image.control.linker_version && !opts.dynamic.lld_exports,
        relocatable: opts.image.relocatable,
        lld: opts.dynamic.lld_exports,
        toc_sort: !opts.image.control.no_toc_sort,
        no_warn_mismatch: opts.target.no_warn_mismatch,
        script: opts.script.sections,
        build_id: opts.image.build_id,
        symbol_order: opts.symbols.symbol_order,
        section_ordering: opts.symbols.section_ordering,
        section_ordering_script: opts.symbols.section_ordering_script,
        warn_symbol_ordering: opts.symbols.warn_symbol_ordering,
        balanced_order: opts.sections.balanced_order,
        call_graph_profile_sort: opts.sections.call_graph_profile_sort,
        call_graph_order: opts.sections.call_graph_order,
        print_symbol_order: opts.sections.print_symbol_order,
        section_order: &opts.sections.section_order,
        gc_sections: opts.sections.gc_sections,
        force_common: opts.script.force_common,
        orphan_handling: opts.script.orphan_handling,
        script_tails: !opts.dynamic.lld_exports || opts.target.tail_merge_strings,
        sort_common: opts.script.sort_common,
        package_metadata: opts.image.package_metadata,
        memtag: opts.image.memtag,
        cet: opts.image.cet,
        property_stack_size: opts.image.property_stack_size,
        memory_seal: opts.image.memory_seal,
        x86: matches!(opts.target.arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86),
        aarch64: opts.target.arch.is_aarch64(),
        just_symbols: opts.image.just_symbols,
        sframe_relocation: bald_sframe::start_relocation(opts.target.arch)
            .filter(|_| !opts.image.relocatable && opts.script.sections.is_none()),
        elf32: opts.target.arch.is_32bit(),
        arm_merge_exidx: opts.target.arm.merge_exidx,
    }
}

fn assign_options<'opts>(opts: &Options<'opts>) -> bald_layout_assign::AssignOptions<'opts> {
    let debug = bald_layout_bin_names::DebugOutput::new(opts.sections.strip_debug, false, opts.dynamic.lld_exports)
        .with_gdb_only(opts.sections.strip_debug_gdb);
    bald_layout_assign::AssignOptions {
        lazy_local_values: false,
        stripped_debug: if debug == bald_layout_bin_names::DebugOutput::StripLld {
            bald_layout_assign_locals::StrippedDebug::Pending
        } else {
            bald_layout_assign_locals::StrippedDebug::Off
        },
        noinhibit_exec: opts.image.noinhibit_exec,
        no_cross_refs: opts.script.no_cross_refs,
        localize_hidden: opts.dynamic.export_dynamic,
        dynamic_list: opts.symbols.dynamic_list,
        stats: opts.stats,
        sections: bald_layout_assign_sections::SectionOptions {
            noinhibit_exec: opts.image.noinhibit_exec,
            gc_sections: opts.sections.gc_sections,
            arm_merge_exidx: opts.target.arm.merge_exidx,
            no_cross_refs: opts.script.no_cross_refs,
            early_defined: opts.script.early_defined,
            lld: opts.dynamic.lld_exports,
            arch: opts.target.arch,
            pie: opts.image.pie,
            relro: opts.dynamic.relro,
            shared: opts.image.shared,
            page_size: opts.target.page_size,
            common_page_size: opts.target.common_page_size,
            image_base: opts.image.image_base,
            emit_relocs: opts.sections.emit_relocs,
            incremental: (opts.image.incremental, opts.image.slots),
            script: opts.script.sections,
            orphan_diagnostics: bald_layout_orphan_diagnostics::Options {
                pic: opts.image.pie || opts.image.shared,
                arch: opts.target.arch,
                lld: opts.dynamic.lld_exports,
                handling: opts.script.orphan_handling,
                symbol_tables: !opts.sections.strip_all || opts.sections.emit_relocs,
                section_headers: !opts.image.no_section_headers,
                relocatable: false,
            },
            magic: opts.image.magic,
            rosegment: opts.image.rosegment,
            section_start: opts.script.section_start,
            execute_only: opts.image.execute_only,
            spare_program_headers: opts.image.spare_program_headers,
            s390_pgste: opts.image.s390_pgste,
            gnu_stack: opts.image.gnu_stack.is_some(),
            headerless: opts.image.headerless,
            now: opts.dynamic.now,
            check_sections: opts.image.check_sections,
            control: opts.image.control,
        },
        finish: bald_layout_assign_finish::FinishOptions {
            arch: opts.target.arch,
            output_machine: opts.target.output_machine,
            entry: opts.image.entry,
            thumb_entry: opts.image.thumb_entry,
            entry_warning: opts.image.entry_warning,
            pie: opts.image.pie,
            shared: opts.image.shared,
            e_flags: opts.target.e_flags,
            osabi: opts.target.osabi,
            x86_call_nop: opts.target.x86_call_nop,
            x86_relax: opts.target.relax,
            ppc64_power10_stubs: opts.target.ppc64_power10_stubs,
            lld: opts.dynamic.lld_exports,
            arm: opts.target.arm,
            no_section_headers: opts.image.no_section_headers,
            paged: opts.image.magic == bald_args_elf::Magic::Normal,
            max_page_size_explicit: opts.target.max_page_size_explicit,
            bare_page_default: !opts.dynamic.lld_exports
                && opts.target.arm.bare_metal
                && opts.script.sections.is_none(),
            noinhibit_exec: opts.image.noinhibit_exec,
            s390_pgste: opts.image.s390_pgste,
            gnu_stack: opts.image.gnu_stack,
            dead_reloc: opts.image.dead_reloc,
            android_relr_tags: opts.dynamic.android_relr_tags,
            mark_plt: opts.dynamic.mark_plt,
            gnu_unique: opts.symbols.gnu_unique,
        },
        relax_gp: opts.target.relax_gp,
        strip_all: opts.sections.strip_all,
        emit_relocs: opts.sections.emit_relocs,
        discard_locals: opts.sections.discard_locals,
        temporaries: opts.sections.temporaries,
        unique_locals: opts.sections.unique_locals,
        retain_symbols: opts.symbols.retain_symbols,
        version_script: opts.symbols.version_script,
    }
}

fn dynamic_options<'a, 'opts>(
    opts: &'a Options<'opts>,
    scan: bald_layout_dyn_scan::ScanOptions<'a>,
) -> bald_layout_dyn_options::DynamicOptions<'a>
where
    'opts: 'a,
{
    bald_layout_dyn_options::DynamicOptions {
        scan,
        selection: bald_layout_dyn_select::SelectionOptions {
            script_facts: opts.script.early_defined.map(Vec::as_slice),
            undefined_glob: opts.dynamic.undefined_glob,
            require_defined: opts.dynamic.require_defined,
            gc_sections: opts.sections.gc_sections,
            order: bald_dso_selection_policy::order::InputOrder {
                positional: opts.dynamic.positional_input_order,
                file_positions: opts.dynamic.file_input_indices,
                dso_positions: opts.dynamic.dso_input_indices,
            },
            unresolved: bald_layout_dyn_select::UnresolvedPolicy {
                undef_action: opts.dynamic.undef_action,
                shared: opts.image.shared,
                no_undefined: opts.dynamic.no_undefined,
                unresolved: opts.dynamic.unresolved,
                allow_shlib_undefined: opts.dynamic.allow_shlib_undefined,
            },
            lld: opts.dynamic.lld_exports,
        },
        info: bald_layout_dyn_info::DynInfoOptions {
            no_combreloc: opts.dynamic.no_combreloc,
            ignore_data_address_equality: opts.symbols.ignore_data_address_equality,
            ignore_function_address_equality: opts.symbols.ignore_function_address_equality,
            script: opts.script.sections,
            dso_positions: opts.dynamic.dso_input_indices,
            arch: opts.target.arch,
            lld: opts.dynamic.lld_exports,
            noinhibit_exec: opts.image.noinhibit_exec,
            shared: opts.image.shared,
            pie: opts.image.pie,
            export_dynamic: opts.dynamic.export_dynamic,
            hash_style: opts.dynamic.hash_style,
            soname: opts.dynamic.soname,
            output_basename: opts.dynamic.output_basename,
            rpath: opts.dynamic.rpath,
            legacy_rpath: opts.dynamic.legacy_rpath,
            audit: opts.dynamic.audit.as_deref(),
            depaudit: opts.dynamic.depaudit.as_deref(),
            filter: opts.dynamic.filter,
            auxiliary: opts.dynamic.auxiliary,
            version_script: opts.symbols.version_script,
            diagnostics: None,
            replay_warning: None,
        },
        output: bald_layout_dyn_options::DynamicOutputOptions {
            noinhibit_exec: opts.image.noinhibit_exec,
            force_dynamic: !opts.dynamic.lld_exports
                && opts.dynamic.interp.is_empty()
                && (opts.dynamic.export_dynamic || opts.symbols.dynamic_list.is_some()),
            arch: opts.target.arch,
            lld: opts.dynamic.lld_exports,
            shared: opts.image.shared,
            pie: opts.image.pie,
            interp: opts.dynamic.interp,
            interp_given: opts.dynamic.interp_given,
            pie_loader: pie_loader(opts),
            hash_style: opts.dynamic.hash_style,
            android_relr_tags: opts.dynamic.android_relr_tags,
            android_packed_relocs: opts.dynamic.android_packed_relocs,
            legacy_rpath: opts.dynamic.legacy_rpath,
            mark_plt: opts.dynamic.mark_plt,
            arm_thumb: false,
            arm_long_plt: opts.target.arm.long_plt,
            ppc64_power10_stubs: opts.target.ppc64_power10_stubs,
            init: opts.dynamic.init,
            fini: opts.dynamic.fini,
            bind_now: opts.dynamic.now,
            symbolic: (opts.image.shared || opts.dynamic.lld_exports)
                && opts.symbols.bsymbolic == bald_args_elf::Bsymbolic::All
                && (opts.symbols.dynamic_list.is_none() || opts.dynamic.lld_exports),
            dt_flags_1: opts.dynamic.dt_flags_1,
            gnu_flags_1: opts.dynamic.gnu_flags_1,
            dt_flags: opts.dynamic.dt_flags,
            text: opts.dynamic.text,
            rodynamic: opts.dynamic.rodynamic,
            // `-z ibtplt` is x86's; AArch64's pads follow the merged BTI bit.
            ibt_plt: opts.image.cet.ibt_plt
                && matches!(opts.target.arch, bald_elf_types::Arch::X86_64 | bald_elf_types::Arch::X86),
            pac_plt: opts.image.cet.pac_plt && opts.target.arch.is_aarch64(),
            retpoline_plt: opts.image.cet.retpoline_plt,
            spare_dynamic_tags: opts.dynamic.spare_dynamic_tags,
            memtag: (opts.image.memtag).dynamic_tags(opts.target.arch.is_aarch64()),
            placed_sections: !opts.script.section_start.is_empty(),
        },
        script: opts.script.sections,
        pack_relative_relocs: opts.dynamic.pack_relative_relocs,
        pack_relative_relocs_glibc: opts.dynamic.pack_relative_relocs_glibc,
    }
}

pub struct BuildOptions<'a> {
    pub bin_core: bald_layout_bin_types::options::BinOptions<'a>,
    pub bin_finish: bald_layout_bin::BinFinishOptions<'a>,
    pub scan: bald_layout_dyn_scan::ScanOptions<'a>,
    pub dynamic: bald_layout_dyn_options::DynamicOptions<'a>,
    pub assign: bald_layout_assign::AssignOptions<'a>,
    pub eh_frame_hdr: bool,
    pub plt_unwind: bool,
    pub branch_sites: bool,
}

/// A PIE whose interpreter `-dynamic-linker` named (see
/// `DynamicOutputOptions::pie_loader`).
fn pie_loader(opts: &Options<'_>) -> bool {
    opts.image.pie && !opts.image.shared && opts.dynamic.interp_given && !opts.dynamic.interp.is_empty()
}

pub fn build_options<'a, 'opts>(opts: &'a Options<'opts>) -> BuildOptions<'a>
where
    'opts: 'a,
{
    let pic = opts.image.pie || opts.image.shared;
    let notext_words =
        bald_reloc_scan::notext_words(opts.target.arch, !opts.dynamic.text, opts.dynamic.lld_exports, pic);
    let scan = bald_layout_dyn_scan::ScanOptions {
        emit_symtab: !opts.sections.strip_all,
        tls_ie_layout: opts.script.sections.is_none()
            && opts.script.section_start.is_empty()
            && opts.image.control.section_order.is_empty()
            && opts.image.control.section_align.is_empty(),
        noinhibit_exec: opts.image.noinhibit_exec,
        arch: opts.target.arch,
        pie: opts.image.pie,
        pack_relative_relocs: opts.dynamic.pack_relative_relocs,
        arm: opts.target.arm,
        x86_no_reloc_overflow: opts.target.x86_no_reloc_overflow,
        notext_words,
        notext_protected: bald_reloc_scan::notext_protected_words(
            opts.target.arch,
            !opts.dynamic.text,
            opts.dynamic.lld_exports,
            pic,
        ),
        no_copy_reloc: opts.dynamic.no_copy_reloc,
        x86_relax: opts.target.relax,
        x86_far_got: None,
        prepare: bald_layout_dyn_scan::ScanPrepareOptions {
            memtag: opts.image.memtag.dynamic_tags(opts.target.arch.is_aarch64()).is_some(),
            diagnostics: None,
            shared: opts.image.shared,
            export_dynamic: opts.dynamic.export_dynamic,
            version_script: opts.symbols.version_script,
            dynamic_list: opts.symbols.dynamic_list,
            dynamic_list_symbolic: opts.symbols.dynamic_list_symbolic,
            dynamic_data: opts.symbols.dynamic_data,
            no_undefined_version: opts.symbols.no_undefined_version,
            bsymbolic: opts.symbols.bsymbolic,
            exclude_libs: opts.symbols.exclude_libs,
            excluded_lto_symbols: opts.symbols.excluded_lto_symbols,
            dynamic_undefined_weak: opts.symbols.dynamic_undefined_weak,
            pie_loader: pie_loader(opts),
            no_dynamic_linker: opts.dynamic.interp.is_empty(),
            pie: opts.image.pie,
            script: opts.script.sections,
            gc_sections: opts.sections.gc_sections,
            allow_shlib_undefined: opts.dynamic.allow_shlib_undefined,
            lld_exports: opts.dynamic.lld_exports,
            needed: opts.dynamic.needed,
            // Under `-z text` too: the word is then refused as a text
            // relocation, as the references do, rather than settled to 0.
            notext_weak_words: pic
                && bald_reloc_scan::notext_words(opts.target.arch, true, opts.dynamic.lld_exports, pic)
                || !opts.dynamic.lld_exports
                    && opts.target.arch == bald_elf_types::Arch::Ppc32
                    && opts.symbols.dynamic_undefined_weak == Some(true),
        },
    };
    BuildOptions {
        bin_core: bin_options(opts),
        bin_finish: bin_finish_options(opts),
        scan,
        dynamic: dynamic_options(opts, scan),
        assign: assign_options(opts),
        eh_frame_hdr: opts.sections.eh_frame_hdr
            && (opts.dynamic.lld_exports || bald_layout_bin_names::gnu_frame_header(opts.script.sections)),
        plt_unwind: !opts.image.relocatable
            && !opts.dynamic.lld_exports
            && !opts.sections.no_ld_generated_unwind_info
            && matches!(
                opts.target.arch,
                bald_elf_types::Arch::X86
                    | bald_elf_types::Arch::X86_64
                    | bald_elf_types::Arch::Ppc64
                    | bald_elf_types::Arch::Ppc64Be
                    | bald_elf_types::Arch::Ppc64V1
                    | bald_elf_types::Arch::Ppc32
            )
            && !bald_layout_bin_names::discarded_note(opts.script.sections, b".eh_frame"),
        branch_sites: opts.target.branch_to_branch && !opts.image.relocatable,
    }
}

/// Binding policy for a cold script-type reclassification check.
pub fn binding_policy<'a>(opts: &'a Options<'_>) -> bald_layout_dyn_common::binding::BindingPolicy<'a> {
    bald_layout_dyn_common::binding::BindingPolicy {
        shared: opts.image.shared,
        bsymbolic: opts.symbols.bsymbolic,
        dynamic_list: opts.symbols.dynamic_list,
        dynamic_list_symbolic: opts.symbols.dynamic_list_symbolic,
        dynamic_data: opts.symbols.dynamic_data,
        version_script: opts.symbols.version_script,
        exclude_libs: opts.symbols.exclude_libs,
        lld: opts.dynamic.lld_exports,
        excluded_lto_symbols: opts.symbols.excluded_lto_symbols,
    }
}
