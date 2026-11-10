mod static_ifunc;
use anyhow::Result;
use bald_elf_types::Arch;
use bald_got_types::GotTable;
use bald_input_types::{FileRef, SectionRelocationId, SymbolValue};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_placement::{Deletions, Placement};
use bald_layout_types::{DynInfo, IfuncSections, IpltTable};
use bald_output_dyn_meta::{HashLayout, VersionLayout, write_hash_tables, write_version_tables};
use bald_output_dyn_relocs as relocs;
use bald_output_dyn_symbols::{DynamicSymbols, SymbolLayout, write_symbols};
use bald_output_dyn_tables::plt;
use bald_output_dyn_tables::table;
use bald_resolve_types::Resolution;
#[derive(Clone, Copy)]
pub struct DynamicLayout<'a, 'link> {
    pub compare_reused: bool,
    pub thunk_targets: &'a [u64],
    pub cet: Option<&'a bald_relink_reuse::Session>,
    pub common_sec: Option<OutputSectionId>,
    pub eh_sec: Option<OutputSectionId>,
    pub eh: &'a bald_layout_script_types::EhFrames,
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub got: &'a GotTable,
    pub got_addr: u64,
    pub ppc64_toc: u64,
    pub got_sec: Option<OutputSectionId>,
    pub interp_sec: Option<OutputSectionId>,
    pub ifuncs: (&'a IpltTable, &'a [u64]),
    pub ifunc_sections: Option<IfuncSections>,
    pub abs64_sites: &'a [Vec<SectionRelocationId>],
    pub auth_data_sites: Option<&'a bald_layout_types::AuthDataSites>,
    pub global_flags: &'a [u8],
    pub values: &'a [&'link [SymbolValue]],
    pub tls_vaddr: u64,
    pub pie: bool,
    pub lld: bool,
    pub shared: bool,
    pub gnu_unique: bool,
    pub android_relr_tags: bool,
    pub mark_plt: bool,
    pub ppc64_power10_stubs: bool,
    pub dynamic: Option<&'a DynInfo>,
    pub deletions: &'a Deletions,
    pub relr: Option<&'a [u64]>,
}
pub fn write_dynamic<'link>(
    cache: bald_input_cache_state::CacheRecorder<'link>,
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: DynamicLayout<'_, 'link>,
    interp_path: &str,
) -> Result<bald_output_plt::RelAddends> {
    let addends = bald_output_plt::RelAddends::default();
    let Some(dynamic) = layout.dynamic else {
        static_ifunc::write(out, files, resolution, layout)?;
        if let Some(section) =
            layout.interp_sec.map(|id| &layout.outsecs[id]).filter(|section| section.backend_metadata.produced())
        {
            bald_output_dyn_symbols::write_static_interpreter(out, section, interp_path)?;
        }
        return Ok(addends);
    };
    let metadata = &dynamic.metadata;
    let sections = &dynamic.layout;
    let dynamic_symbols = write_symbols(
        cache,
        out,
        files,
        resolution,
        SymbolLayout {
            common_sec: layout.common_sec,
            eh_sec: layout.eh_sec,
            arch: layout.arch,
            outsecs: layout.outsecs,
            order: layout.order,
            placements: layout.placements,
            merge: layout.merge,
            tls_vaddr: layout.tls_vaddr,
            lld: metadata.lld,
            shared: layout.shared,
            pic: layout.shared || layout.pie,
            gnu_unique: layout.gnu_unique,
            deletions: layout.deletions,
        },
        DynamicSymbols {
            iplt: layout.ifuncs.0,
            iplt_resolvers: layout.ifuncs.1,
            interp_sec: sections.interp_sec,
            dynstr_sec: sections.dynstr_sec,
            dynstr: &metadata.dynstr,
            dynsyms: &metadata.dynsyms,
            sparc_registers: &metadata.sparc_registers,
            unaligned_base: metadata.unaligned_base,
            dynsym_name_offs: &metadata.dynsym_name_offs,
            dynsym_undef_overrides: &metadata.dynsym_undef_overrides,
            copies: &metadata.copies,
            plt_map: &metadata.plt_map,
            canonical_plts: &metadata.canonical_plts,
            copy_aliases: &metadata.copy_aliases,
            dynsym_sec: sections.dynsym_sec,
        },
        interp_path,
    )?;
    write_hash_tables(
        out,
        HashLayout {
            arch: layout.arch,
            outsecs: layout.outsecs,
            dynstr: &metadata.dynstr,
            dynsym_hashes: &metadata.dynsym_hashes,
            hash_sec: sections.hash_sec,
            gnu_hash_sec: sections.gnu_hash_sec,
            gnu_hash_symoffset: metadata.gnu_hash_symoffset,
            gnu_hash_nexports: metadata.gnu_hash_nexports,
        },
        &dynamic_symbols,
    )?;
    plt::write(
        out,
        layout.arch,
        layout.outsecs,
        layout.shared || layout.pie,
        plt::PltLayout {
            sections: sections.plt.entries(),
            reserved_got_plt: sections.plt.reserved(),
            dynamic_sec: sections.dynamic_sec,
            symbols: &metadata.plt_syms,
            dynsym_map: &metadata.dynsym_map,
            got_addr: if layout.arch.is_ppc64() { layout.ppc64_toc.wrapping_sub(0x8000) } else { layout.got_addr },
            mark_plt: layout.mark_plt,
            tlsdesc_got: 0,
            ppc64_power10_stubs: layout.ppc64_power10_stubs,
            canonical_plts: metadata.canonical_plts.iter().next().map(|_| &metadata.canonical_plts),
            lld: metadata.lld,
            thunk_targets: layout.thunk_targets,
        },
    )?;
    let relocation_layout = bald_output_dyn_records::context::RelocationLayout {
        lld: metadata.lld,
        compare_reused: layout.compare_reused,
        cet: layout
            .cet
            .filter(|_| sections.android_reloc_count == 0 && layout.arch == Arch::X86_64)
            .map(|session| (session, cache.next_generation(), cache.read())),
        arch: layout.arch,
        outsecs: layout.outsecs,
        placements: layout.placements,
        got: layout.got,
        got_addr: layout.got_addr,
        got_sec: layout.got_sec,
        iplt_resolvers: layout.ifuncs.1,
        iplt: layout.ifuncs.0,
        ifunc_sections: layout.ifunc_sections,
        abs64_sites: layout.abs64_sites,
        eh: layout.eh_sec.map(|section| (section, layout.eh)),
        auth_data_sites: layout.auth_data_sites,
        global_flags: layout.global_flags,
        merge: layout.merge,
        values: layout.values,
        tls_base: layout.tls_vaddr,
        pie: layout.pie,
        shared: layout.shared,
        addends: &addends,
        deletions: layout.deletions,
    };
    let relocation_info = bald_output_dyn_records::context::RelocationInfo {
        tlsdesc: sections.tlsdesc.as_deref(),
        memtag: sections.memtag_globals.as_ref().map(|state| &state.tags),
        auth_relr: sections.auth_relr.as_ref().is_some_and(|state| state.section.is_some() && !state.fallback),
        rela_dyn_sec: sections.rela_dyn_sec,
        relr_dyn_sec: sections.relr_dyn_sec,
        rela_plt_sec: sections.rela_plt_sec,
        relacount: sections.relacount,
        plt_symbol_count: metadata.plt_syms.len(),
        glob_dat: &metadata.glob_dat,
        copies: &metadata.copies,
        copy_aliases: &metadata.copy_aliases,
        preemptible: &metadata.preemptible,
        dynsym_map: &metadata.dynsym_map,
        unaligned_base: metadata.unaligned_base.map(|id| (id, layout.outsecs[sections.dynsym_sec].addr)),
        loader: sections.interp_sec.is_some() || layout.shared,
    };
    if let Some(plan) = sections.tlsdesc.as_deref() {
        bald_tlsdesc::write_code(out, plan, layout.outsecs, layout.arch, layout.got_addr)?;
        bald_output_dyn_records::tls::write_plt(out, resolution, relocation_layout, relocation_info)?;
    }
    relocs::write_iplt(out, relocation_layout, relocation_info)?;
    if let Some(groups) = &sections.input_relocations {
        bald_layout_dyn_claims::write::emit(out, files, resolution, relocation_layout, relocation_info, groups)?;
    } else {
        relocs::write_dynamic(out, files, resolution, relocation_layout, relocation_info)?;
    }
    if !metadata.no_combreloc
        && let Some((start, size, _)) = sections.input_relocations.as_ref().and_then(|groups| {
            bald_layout_dyn_claims::write::joined(groups, layout.outsecs, layout.arch.reloc_entry_size())
        })
    {
        let start = usize::try_from(start)?;
        let size = usize::try_from(size)?;
        bald_output_reloc_order::sort(&mut out[start..start + size], layout.arch, &dynamic_symbols, false, true);
    }
    if let Some(section) = sections.rela_dyn_sec
        && !layout.outsecs[section].is_nobits()
        && (metadata.lld || files.iter().any(|file| file.symbol_features.has_ifunc()))
    {
        let section = &layout.outsecs[section];
        let start = section.offset.get() as usize;
        let size = if sections.android_reloc_count != 0 {
            sections.android_reloc_count as usize
                * match (layout.arch.is_32bit(), layout.arch.uses_rela()) {
                    (true, true) => 12,
                    (true, false) => 8,
                    (false, true) => 24,
                    (false, false) => 16,
                }
        } else {
            sections
                .input_relocations
                .as_ref()
                .map_or(section.size, |groups| groups.pool_count() * layout.arch.reloc_entry_size())
                as usize
        };
        bald_output_reloc_order::sort(
            &mut out[start..start + size],
            layout.arch,
            &dynamic_symbols,
            metadata.lld,
            !metadata.no_combreloc,
        );
    }
    if let Some(groups) = &sections.input_relocations
        && files.iter().any(|file| file.symbol_features.has_ifunc())
    {
        for group in &groups.groups {
            if let Some(id) = group.section.filter(|&id| !layout.outsecs[id].is_nobits()) {
                let section = &layout.outsecs[id];
                let start = section.offset.get() as usize;
                bald_output_reloc_order::sort(
                    &mut out[start..start + section.size as usize],
                    layout.arch,
                    &dynamic_symbols,
                    false,
                    !metadata.no_combreloc,
                );
            }
        }
    }
    relocs::write_relr(out, relocation_layout, relocation_info, layout.relr)?;
    let packed_size = if sections.android_reloc_count > 0
        && sections.rela_dyn_sec.is_some_and(|id| !layout.outsecs[id].is_nobits())
    {
        let section = &layout.outsecs[sections.rela_dyn_sec.unwrap()];
        Some(bald_android_relocs::pack_into(
            out,
            section.offset.get(),
            section.size,
            sections.android_reloc_count,
            !layout.arch.is_32bit(),
            layout.arch.uses_rela(),
        )?)
    } else {
        None
    };
    write_version_tables(
        out,
        VersionLayout {
            outsecs: layout.outsecs,
            gnu_version_sec: sections.gnu_version_sec,
            gnu_version_r_sec: sections.gnu_version_r_sec,
            gnu_version_d_sec: sections.gnu_version_d_sec,
            versym: &metadata.versym,
            verneeds: &metadata.verneeds,
            verdefs: &metadata.verdefs,
        },
    )?;
    table::write(
        out,
        resolution,
        layout.arch,
        layout.outsecs,
        layout.shared,
        layout.android_relr_tags,
        table::TableLayout {
            tlsdesc: sections.tlsdesc.as_deref(),
            got_addr: layout.got_addr,
            sparc_registers: &metadata.sparc_registers,
            variant_cc: matches!(layout.arch.e_machine(), bald_elf_types::EM_AARCH64 | bald_elf_types::EM_RISCV)
                && metadata.plt_syms.iter().any(|id| resolution.globals[id.index()].variant_cc),
            sections: table::TableSections {
                dynsym: sections.dynsym_sec,
                dynstr: sections.dynstr_sec,
                hash: sections.hash_sec,
                gnu_hash: sections.gnu_hash_sec,
                init_array: sections.init_array_sec,
                fini_array: sections.fini_array_sec,
                preinit_array: sections.preinit_array_sec,
                rela_dyn: sections.rela_dyn_sec,
                relr_dyn: sections.relr_dyn_sec,
                auth_relr_dyn: sections.auth_relr.as_ref().and_then(|state| state.section),
                rela_plt: sections.rela_plt_sec,
                got_plt: sections.plt.entries().map(|plt| plt.got),
                plt: sections.plt.entries().map(|plt| plt.code),
                gnu_version: sections.gnu_version_sec,
                gnu_version_r: sections.gnu_version_r_sec,
                gnu_version_d: sections.gnu_version_d_sec,
                dynamic: sections.dynamic_sec,
            },
            names: table::LoaderNames {
                lld: metadata.lld,
                needed: &metadata.needed_off,
                soname: metadata.soname_off,
                runpath: metadata.runpath_off,
                legacy_rpath: metadata.legacy_rpath,
                filters: &metadata.filter_offs,
                auxiliaries: &metadata.auxiliary_offs,
                audit: metadata.audit_off,
                depaudit: metadata.depaudit_off,
            },
            lifecycle: table::Lifecycle { init_symbol: sections.init_symbol, fini_symbol: sections.fini_symbol },
            packed_size,
            relocation_range: sections.input_relocations.as_ref().map(|groups| {
                bald_layout_dyn_claims::write::range(
                    groups,
                    layout.outsecs,
                    sections.rela_dyn_sec.is_some(),
                    layout.arch.reloc_entry_size(),
                )
            }),
            dynstr_len: metadata.dynstr.len(),
            relacount: if metadata.lld && metadata.no_combreloc {
                0
            } else {
                sections.input_relocations.as_ref().map_or(sections.relacount, |groups| {
                    bald_layout_dyn_claims::write::relative_prefix(
                        groups,
                        layout.outsecs,
                        sections.relacount,
                        !metadata.no_combreloc,
                        layout.arch.reloc_entry_size(),
                    )
                })
            },
            verneed_count: metadata.verneeds.len(),
            verdef_count: metadata.verdefs.len(),
            dt_flags: sections.dt_flags,
            dt_flags_1: sections.dt_flags_1,
            gnu_flags_1: sections.gnu_flags_1,
            dyn_count: sections.dyn_count,
            ppc64_multi_toc: metadata.ppc64_multi_toc,
            mark_plt: layout.mark_plt,
            plt_protection: sections.plt.entries().map_or((false, false), |plt| (plt.header_ibt, plt.pac)),
            memtag: sections.memtag,
            memtag_globals: sections.memtag_globals.as_ref().map(|state| state.section),
        },
    )?;
    if layout.arch.big_endian() {
        swap_tables(out, layout.arch, layout.outsecs, sections, metadata.plt_syms.len() as u64);
    }
    Ok(addends)
}

fn swap_tables(
    out: &mut [u8],
    arch: Arch,
    outsecs: &[OutputSection],
    sections: &bald_layout_types::DynamicLayout,
    plt_count: u64,
) {
    use bald_elf_byteorder::{Class, swap_gnu_hash, swap_records, swap_verdef, swap_verneed, swap_words};
    let class = Class::of(arch.is_32bit());
    let relocation = if arch.uses_rela() { class.rela } else { class.rel };
    let mut bytes = |section: Option<OutputSectionId>, swap: &dyn Fn(&mut [u8])| {
        if let Some(id) = section.filter(|&id| !outsecs[id].is_nobits()) {
            let section = &outsecs[id];
            let start = section.offset.get() as usize;
            let size = sections
                .input_relocations
                .as_ref()
                .filter(|groups| groups.pool == id)
                .map_or(section.size, |groups| groups.pool_count() * arch.reloc_entry_size());
            swap(&mut out[start..start + size as usize]);
        }
    };
    bytes(Some(sections.dynsym_sec), &|b| swap_records(b, class.sym));
    let hash_word = arch.sysv_hash_word() as usize;
    bytes(sections.hash_sec, &|b| swap_words(b, hash_word));
    bytes(sections.gnu_hash_sec, &|b| swap_gnu_hash(b, class, false));
    // SPARC's `.got.plt` is its `.plt`, written in its order already.
    bytes(sections.plt.entries().filter(|plt| plt.got != plt.code).map(|plt| plt.got), &|b| {
        let size =
            if arch.is_arm() { ((arch.got_plt_reserved() + plt_count) * arch.word_size()) as usize } else { b.len() };
        swap_words(&mut b[..size], class.word);
    });
    bytes(sections.plt.reserved(), &|b| swap_words(b, class.word));
    bytes(sections.rela_plt_sec, &|b| swap_records(b, relocation));
    if sections.android_reloc_count == 0 {
        bytes(sections.rela_dyn_sec, &|b| swap_records(b, relocation));
    }
    if let Some(groups) = &sections.input_relocations {
        for group in &groups.groups {
            bytes(group.section, &|b| swap_records(b, relocation));
        }
    }
    bytes(sections.relr_dyn_sec, &|b| swap_words(b, class.word));
    bytes(sections.gnu_version_sec, &|b| swap_words(b, 2));
    bytes(sections.gnu_version_r_sec, &|b| swap_verneed(b, false));
    bytes(sections.gnu_version_d_sec, &|b| swap_verdef(b, false));
    bytes(Some(sections.dynamic_sec), &|b| swap_records(b, class.dyn_));
}
