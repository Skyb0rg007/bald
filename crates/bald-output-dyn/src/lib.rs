//! The dynamic-linking tables of the output image: .interp, .dynsym and
//! its hash tables, PLT/.got.plt, .rela.dyn/.rela.plt, symbol versioning,
//! and .dynamic itself.

mod plt;
mod relocs;
mod table;

use anyhow::Result;

use bald_input_types::FileRef;
use bald_layout_types::Layout;
use bald_output_dyn_meta::{write_hash_tables, write_version_tables};
use bald_output_dyn_symbols::{SymbolLayout, write_symbols};
use bald_resolve_types::Resolution;

/// Write .interp, .dynsym/.dynstr/.hash, the lazy-binding PLT and .got.plt,
/// the dynamic relocation tables, and .dynamic.
pub fn write_dynamic<'link>(
    cache: bald_input_cache_state::CacheRef<'link>,
    out: &mut [u8],
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    layout: &Layout<'link>,
    interp_path: &str,
) -> Result<()> {
    let Some(dynamic) = &layout.dynamic else {
        return Ok(());
    };
    let dynamic_symbols = write_symbols(
        cache,
        out,
        files,
        resolution,
        SymbolLayout {
            arch: layout.arch,
            outsecs: &layout.outsecs,
            order: &layout.order,
            placements: &layout.placements,
            merge: &layout.merge,
            tls_vaddr: layout.tls.map(|tls| tls.vaddr).unwrap_or(0),
            shared: layout.shared,
            gnu_unique: layout.gnu_unique,
        },
        dynamic,
        interp_path,
    );
    write_hash_tables(out, dynamic, layout.arch, &layout.outsecs, &dynamic_symbols);
    plt::write(
        out,
        layout.arch,
        &layout.outsecs,
        layout.shared || layout.pie,
        dynamic,
    );
    let relocation_layout = relocs::RelocationLayout {
        arch: layout.arch,
        outsecs: &layout.outsecs,
        placements: &layout.placements,
        got: &layout.got,
        got_addr: layout.got_addr,
        iplt_resolvers: &layout.iplt_resolvers,
        ifunc_sections: layout.ifunc_sections,
        abs64_sites: &layout.abs64_sites,
        global_flags: &layout.global_flags,
        merge: &layout.merge,
        values: &layout.values,
        tls_base: layout.tls.map(|tls| tls.vaddr).unwrap_or(0),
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
    write_version_tables(out, dynamic, &layout.outsecs);
    table::write(
        out,
        resolution,
        layout.arch,
        &layout.outsecs,
        layout.shared,
        layout.android_relr_tags,
        dynamic,
    )
}
