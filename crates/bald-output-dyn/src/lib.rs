//! The dynamic-linking tables of the output image: .interp, .dynsym and
//! its hash tables, PLT/.got.plt, .rela.dyn/.rela.plt, symbol versioning,
//! and .dynamic itself.

mod plt;
mod relocs;
mod table;

use anyhow::Result;

use bald_elf::Arch;
use bald_input_types::{FileRef, SectionRelocationId};
use bald_layout_merge_types::{FragMap, OutputSection, OutputSectionId};
use bald_layout_types::{DynInfo, GotTable, IfuncSections, Placement};
use bald_output_dyn_meta::{HashLayout, VersionLayout, write_hash_tables, write_version_tables};
use bald_output_dyn_symbols::{DynamicSymbols, SymbolLayout, write_symbols};
use bald_resolve_types::Resolution;

#[derive(Clone, Copy)]
pub struct DynamicLayout<'a, 'link> {
    pub arch: Arch,
    pub outsecs: &'a [OutputSection],
    pub order: &'a [OutputSectionId],
    pub placements: &'a [&'link mut [Placement]],
    pub merge: &'a [FragMap<'link>],
    pub got: &'a GotTable,
    pub got_addr: u64,
    pub iplt_resolvers: &'a [u64],
    pub ifunc_sections: Option<IfuncSections>,
    pub abs64_sites: &'a [Vec<SectionRelocationId>],
    pub global_flags: &'a [u8],
    pub values: &'a [&'link [u64]],
    pub tls_vaddr: u64,
    pub pie: bool,
    pub shared: bool,
    pub gnu_unique: bool,
    pub android_relr_tags: bool,
    pub dynamic: Option<&'a DynInfo>,
}

/// Write .interp, .dynsym/.dynstr/.hash, the lazy-binding PLT and .got.plt,
/// the dynamic relocation tables, and .dynamic.
pub fn write_dynamic<'link>(
    cache: bald_input_cache_state::CacheRef<'link>,
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: DynamicLayout<'_, 'link>,
    interp_path: &str,
) -> Result<()> {
    let Some(dynamic) = layout.dynamic else {
        return Ok(());
    };
    let dynamic_symbols = write_symbols(
        cache,
        out,
        files,
        resolution,
        SymbolLayout {
            arch: layout.arch,
            outsecs: layout.outsecs,
            order: layout.order,
            placements: layout.placements,
            merge: layout.merge,
            tls_vaddr: layout.tls_vaddr,
            shared: layout.shared,
            gnu_unique: layout.gnu_unique,
        },
        DynamicSymbols {
            interp_sec: dynamic.interp_sec,
            dynstr_sec: dynamic.dynstr_sec,
            dynstr: &dynamic.dynstr,
            dynsyms: &dynamic.dynsyms,
            dynsym_name_offs: &dynamic.dynsym_name_offs,
            dynsym_undef_overrides: &dynamic.dynsym_undef_overrides,
            copies: &dynamic.copies,
            plt_map: &dynamic.plt_map,
            canonical_plts: &dynamic.canonical_plts,
            copy_aliases: &dynamic.copy_aliases,
            dynsym_sec: dynamic.dynsym_sec,
        },
        interp_path,
    );
    write_hash_tables(
        out,
        HashLayout {
            arch: layout.arch,
            outsecs: layout.outsecs,
            dynstr: &dynamic.dynstr,
            dynsym_hashes: &dynamic.dynsym_hashes,
            hash_sec: dynamic.hash_sec,
            gnu_hash_sec: dynamic.gnu_hash_sec,
            gnu_hash_symoffset: dynamic.gnu_hash_symoffset,
            gnu_hash_nexports: dynamic.gnu_hash_nexports,
        },
        &dynamic_symbols,
    );
    plt::write(
        out,
        layout.arch,
        layout.outsecs,
        layout.shared || layout.pie,
        plt::PltLayout {
            plt_sec: dynamic.plt_sec,
            got_plt_sec: dynamic.got_plt_sec,
            rela_plt_sec: dynamic.rela_plt_sec,
            dynamic_sec: dynamic.dynamic_sec,
            symbols: &dynamic.plt_syms,
            dynsym_map: &dynamic.dynsym_map,
        },
    );
    let relocation_layout = relocs::RelocationLayout {
        arch: layout.arch,
        outsecs: layout.outsecs,
        placements: layout.placements,
        got: layout.got,
        got_addr: layout.got_addr,
        iplt_resolvers: layout.iplt_resolvers,
        ifunc_sections: layout.ifunc_sections,
        abs64_sites: layout.abs64_sites,
        global_flags: layout.global_flags,
        merge: layout.merge,
        values: layout.values,
        tls_base: layout.tls_vaddr,
        pie: layout.pie,
        shared: layout.shared,
    };
    let relocation_info = relocs::RelocationInfo {
        rela_dyn_sec: dynamic.rela_dyn_sec,
        relr_dyn_sec: dynamic.relr_dyn_sec,
        rela_plt_sec: dynamic.rela_plt_sec,
        relacount: dynamic.relacount,
        plt_symbol_count: dynamic.plt_syms.len(),
        glob_dat: &dynamic.glob_dat,
        copies: &dynamic.copies,
        preemptible: &dynamic.preemptible,
        dynsym_map: &dynamic.dynsym_map,
    };
    relocs::write_iplt(out, relocation_layout, relocation_info);
    relocs::write_dynamic(out, files, resolution, relocation_layout, relocation_info)?;
    relocs::write_relr(out, files, resolution, relocation_layout, relocation_info)?;
    write_version_tables(
        out,
        VersionLayout {
            outsecs: layout.outsecs,
            gnu_version_sec: dynamic.gnu_version_sec,
            gnu_version_r_sec: dynamic.gnu_version_r_sec,
            gnu_version_d_sec: dynamic.gnu_version_d_sec,
            versym: &dynamic.versym,
            verneeds: &dynamic.verneeds,
            verdefs: &dynamic.verdefs,
        },
    );
    table::write(
        out,
        resolution,
        layout.arch,
        layout.outsecs,
        layout.shared,
        layout.android_relr_tags,
        table::TableLayout {
            sections: table::TableSections {
                dynsym: dynamic.dynsym_sec,
                dynstr: dynamic.dynstr_sec,
                hash: dynamic.hash_sec,
                gnu_hash: dynamic.gnu_hash_sec,
                init: dynamic.init_sec,
                fini: dynamic.fini_sec,
                init_array: dynamic.init_array_sec,
                fini_array: dynamic.fini_array_sec,
                rela_dyn: dynamic.rela_dyn_sec,
                relr_dyn: dynamic.relr_dyn_sec,
                rela_plt: dynamic.rela_plt_sec,
                got_plt: dynamic.got_plt_sec,
                gnu_version: dynamic.gnu_version_sec,
                gnu_version_r: dynamic.gnu_version_r_sec,
                gnu_version_d: dynamic.gnu_version_d_sec,
                dynamic: dynamic.dynamic_sec,
            },
            names: table::LoaderNames {
                needed: &dynamic.needed_off,
                soname: dynamic.soname_off,
                runpath: dynamic.runpath_off,
                filters: &dynamic.filter_offs,
                auxiliaries: &dynamic.auxiliary_offs,
                audit: dynamic.audit_off,
                depaudit: dynamic.depaudit_off,
            },
            lifecycle: table::Lifecycle {
                init_name: dynamic.init_name.as_deref(),
                fini_name: dynamic.fini_name.as_deref(),
            },
            dynstr_len: dynamic.dynstr.len(),
            relacount: dynamic.relacount,
            verneed_count: dynamic.verneeds.len(),
            verdef_count: dynamic.verdefs.len(),
            dt_flags: dynamic.dt_flags,
            dt_flags_1: dynamic.dt_flags_1,
            dyn_count: dynamic.dyn_count,
        },
    )
}
