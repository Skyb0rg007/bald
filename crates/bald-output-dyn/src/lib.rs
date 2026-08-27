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
use bald_output_dyn_symbols::write_symbols;
use bald_resolve_types::Resolution;

/// Write .interp, .dynsym/.dynstr/.hash, the lazy-binding PLT and .got.plt,
/// the dynamic relocation tables, and .dynamic.
pub fn write_dynamic(
    cache: bald_input_cache_state::CacheRef<'_>,
    out: &mut [u8],
    files: &[FileRef],
    resolution: &Resolution,
    layout: &Layout,
    interp_path: &str,
) -> Result<()> {
    let Some(dynamic) = &layout.dynamic else {
        return Ok(());
    };
    let dynamic_symbols =
        write_symbols(cache, out, files, resolution, layout, dynamic, interp_path);
    write_hash_tables(out, dynamic, layout, &dynamic_symbols);
    plt::write(
        out,
        layout.arch,
        &layout.outsecs,
        layout.shared || layout.pie,
        dynamic,
    );
    relocs::write_iplt(out, layout, dynamic);
    relocs::write_dynamic(out, files, resolution, layout, dynamic)?;
    relocs::write_relr(out, files, resolution, layout, dynamic)?;
    write_version_tables(out, dynamic, layout);
    table::write(out, resolution, layout, dynamic)
}
