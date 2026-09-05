//! PE link orchestration and image construction.

mod image;
mod layout;
mod metadata;
mod relocations;
mod symbols;

use anyhow::{Result, bail};
use bald_coff::CoffObject;
use bald_coff_archive::ShortImport;
use bald_pe_write_headers::{
    CoffOptions, HeaderInputs, HeaderOptions, OptionalHeaderOptions, write_headers,
};
use bald_pe_write_plan::{LinkOutput, PeOptions};
use bald_pe_write_prepare::{ExportOptions, PrepareOptions, SyntheticOptions, prepare};

pub fn link<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<Vec<u8>> {
    Ok(link_output(objects, imports, opts)?.image)
}

pub fn link_with_pdb<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<LinkOutput> {
    link_output(objects, imports, opts)
}

fn link_output<'a>(
    objects: &'a [CoffObject<'a>],
    imports: &[ShortImport],
    opts: &PeOptions,
) -> Result<LinkOutput> {
    let mut prepared = prepare(
        objects,
        imports,
        PrepareOptions {
            gc_entry: opts.gc_sections.then_some(opts.entry.as_str()),
            icf: opts.icf,
            validation: bald_pe_write_plan::ValidationOptions {
                machine: opts.machine,
                file_alignment: opts.file_alignment,
                section_alignment: opts.section_alignment,
                stack_reserve: opts.stack_reserve,
                stack_commit: opts.stack_commit,
                heap_reserve: opts.heap_reserve,
                heap_commit: opts.heap_commit,
            },
            exports: ExportOptions {
                requests: &opts.exports,
                all_symbols: opts.export_all_symbols,
                dll_name: &opts.dll_name,
            },
            synthetics: SyntheticOptions {
                machine: opts.machine,
                section_alignment: opts.section_alignment,
                pdb_path: opts.pdb_path.as_deref(),
            },
        },
    )?;
    let image_layout = layout::place_sections(&mut prepared)?;
    let symbols = symbols::resolve(objects, opts.allow_multiple_definition, &prepared)?;
    let import_addresses = symbols::import_addresses(&prepared);
    let mut file = image::build(objects, &prepared, &image_layout)?;
    let mut section_numbers = layout::section_numbers(&prepared)?;

    let base_relocations = relocations::apply(
        &mut file,
        objects,
        relocations::RelocationOptions {
            machine: opts.machine,
            image_base: opts.image_base,
        },
        &prepared,
        &symbols,
        &import_addresses,
        &section_numbers,
    )?;
    image::write_imports(&mut file, &prepared, &import_addresses)?;
    let export_directory = metadata::write_exports(&mut file, &prepared, &symbols)?;
    let reloc_layout = layout::append_base_relocations(
        &mut file,
        &mut prepared,
        &image_layout,
        &mut section_numbers,
        &base_relocations,
    )?;
    let exception_directory = metadata::exception_directory(&mut file, &prepared)?;
    let tls_directory = symbols
        .definitions
        .get(b"_tls_used".as_slice())
        .map_or([0, 0], |definition| [definition.rva, 40]);
    let entry_rva = match symbols.definitions.get(opts.entry.as_bytes()) {
        Some(definition) => definition.rva,
        None if opts.dll => 0,
        None => bail!("undefined entry symbol `{}`", opts.entry),
    };
    let exports = metadata::exported_symbols(&prepared, &symbols);

    write_headers(
        &mut file,
        &HeaderInputs {
            options: HeaderOptions {
                coff: CoffOptions {
                    machine: opts.machine,
                    large_address_aware: opts.large_address_aware,
                    dll: opts.dll,
                },
                optional: OptionalHeaderOptions {
                    image_base: opts.image_base,
                    subsystem: opts.subsystem,
                    file_alignment: opts.file_alignment,
                    section_alignment: opts.section_alignment,
                    stack_reserve: opts.stack_reserve,
                    stack_commit: opts.stack_commit,
                    heap_reserve: opts.heap_reserve,
                    heap_commit: opts.heap_commit,
                    os_version: opts.os_version,
                    image_version: opts.image_version,
                    subsystem_version: opts.subsystem_version,
                },
            },
            output_sections: &prepared.outsecs,
            section_order: &prepared.order,
            entry_rva,
            image_end: reloc_layout.image_end,
            headers_size: image_layout.headers_size,
            reloc_rva: reloc_layout.directory[0],
            reloc_size: reloc_layout.directory[1],
            import_dirs: metadata::import_directories(&prepared, &import_addresses),
            exception_dir: exception_directory,
            export_dir: export_directory,
            tls_dir: tls_directory,
            debug_dir: prepared.debug_plan.as_ref().map_or([0, 0], |debug| {
                [
                    prepared.outsecs[debug.out.index()].rva + debug.directory_off,
                    28,
                ]
            }),
        },
    )?;
    let pdb = metadata::pdb(
        objects,
        opts.machine,
        &prepared,
        &symbols,
        &section_numbers,
        &file,
    )?;
    Ok(LinkOutput {
        image: file,
        pdb,
        exports,
    })
}
