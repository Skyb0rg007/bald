use anyhow::{Context, Result};
use bald_args_diagnostics::Diagnostics;
use bald_dynamic::SharedObject;
use bald_elf_driver_inputs::check_shlib_undefined;
use bald_elf_reports::{MapLayout, render_map, report_symbol_uses};
use bald_input_load::InputContext;
use bald_input_types::FileRef;
use bald_layout_merge_types::OutputSection;
use bald_layout_types::{DynInfo, Layout, Placement, Segment};
use bald_output_apply_types::RelocationLayout;
use bald_output_build::{
    CompressionLayout, JobLayout, apply_compressed_sections, compress_sections,
};
use bald_output_io::OutputTransaction;
use bald_resolve_types::Resolution;
use rayon::prelude::*;
use std::path::{Path, PathBuf};

#[derive(Clone, Copy)]
pub struct SymbolUseOptions<'a> {
    pub trace: &'a [String],
    pub cross_reference: bool,
}

#[derive(Clone, Copy)]
pub struct ExecStackOptions {
    pub requested: Option<bool>,
    pub warn: bool,
    pub error: bool,
}

#[derive(Clone, Copy)]
pub struct RwxSegmentOptions<'a> {
    pub warn: bool,
    pub error: bool,
    pub output: &'a Path,
}

#[derive(Clone, Copy)]
pub struct SharedObjectOptions<'a> {
    pub check_undefined: bool,
    pub dynamic_linker: &'a str,
    pub library_paths: &'a [PathBuf],
}

#[derive(Clone, Copy)]
pub struct MapOptions<'a> {
    pub path: Option<&'a Path>,
    pub print: bool,
}

#[derive(Clone, Copy)]
pub struct CompressionOptions<'a> {
    pub debug: bald_args_elf::DebugCompress,
    pub sections: &'a [(bald_version_script::Pattern, bald_args_elf::DebugCompress)],
}

#[derive(Clone, Copy)]
pub struct PostLayoutOptions<'a> {
    pub symbol_uses: SymbolUseOptions<'a>,
    pub print_memory_usage: bool,
    pub exec_stack: ExecStackOptions,
    pub rwx_segments: RwxSegmentOptions<'a>,
    pub shared_objects: SharedObjectOptions<'a>,
    pub no_cross_refs: &'a [(bool, Vec<Vec<u8>>)],
    pub map: MapOptions<'a>,
    pub compression: CompressionOptions<'a>,
}

pub struct PostLayoutChecks<'a, 'link> {
    pub storage: &'link bald_input_storage::LinkStorage,
    pub input_context: &'a bald_input_load::InputContext<'link>,
    pub diagnostics: &'a bald_args_diagnostics::Diagnostics,
    pub output_transaction: &'a bald_output_io::OutputTransaction,
    pub post_layout: PostLayoutOptions<'a>,
    pub files: &'a [bald_input_types::FileRef<'link>],
    pub discarded: &'a [Option<Vec<bool>>],
    pub dsos: &'a [bald_dynamic::SharedObject<'link>],
    pub resolution: &'a bald_resolve_types::Resolution<'link>,
}

pub fn check_and_compress<'link>(
    checks: PostLayoutChecks<'_, 'link>,
    layout: &mut Layout<'link>,
) -> Result<Vec<(u32, Vec<u8>)>> {
    let PostLayoutChecks {
        input_context,
        storage,
        diagnostics,
        output_transaction,
        post_layout,
        files,
        discarded,
        dsos,
        resolution,
    } = checks;
    report_requested_symbol_uses(files, post_layout.symbol_uses);
    print_memory_usage(&layout.script_regions, post_layout.print_memory_usage);
    check_exec_stack(
        files,
        layout.stack_exec,
        post_layout.exec_stack,
        diagnostics,
    )?;
    check_rwx_segments(&layout.segments, post_layout.rwx_segments, diagnostics)?;
    report_link_warnings(files, discarded, diagnostics);
    check_shared_objects(
        input_context,
        diagnostics,
        post_layout.shared_objects,
        dsos,
        resolution,
        layout.dynamic.as_ref(),
    )?;
    check_cross_references(
        files,
        resolution,
        &layout.placements,
        &layout.outsecs,
        post_layout.no_cross_refs,
    )?;

    // --compress-debug-sections=zlib: deflate the .debug_* sections into the
    // SHF_COMPRESSED format and re-flow the non-alloc file tail before the
    // write. Empty (no-op) otherwise.
    let debug_blobs = if post_layout.compression.debug == Default::default()
        && post_layout.compression.sections.is_empty()
    {
        Vec::new()
    } else {
        let blobs = compress_sections(
            storage,
            files,
            resolution,
            CompressionLayout {
                jobs: JobLayout {
                    outsecs: &layout.outsecs,
                    placements: &layout.placements,
                    icf_folded: &layout.icf_folded,
                    deletions: &layout.deletions,
                },
                relocation: RelocationLayout::from_layout(layout),
                merge_inputs: &layout.merge_inputs,
            },
            post_layout.compression.debug,
            post_layout.compression.sections,
        )?;
        apply_compressed_sections(
            &blobs,
            &mut layout.outsecs,
            &layout.order,
            &mut layout.file_data_end,
        )?;
        blobs
    };

    write_map(
        files,
        resolution,
        MapLayout {
            order: &layout.order,
            outsecs: &layout.outsecs,
            placements: &layout.placements,
        },
        post_layout.map,
        output_transaction,
    )?;
    Ok(debug_blobs)
}

fn report_requested_symbol_uses(files: &[FileRef<'_>], options: SymbolUseOptions<'_>) {
    // -y/--trace-symbol and --cref share one input-symbol walk.
    if !options.trace.is_empty() || options.cross_reference {
        report_symbol_uses(files, options.trace, options.cross_reference);
    }
}

fn print_memory_usage(regions: &[(String, u64, u64, u64)], requested: bool) {
    if !requested || regions.is_empty() {
        return;
    }
    println!("Memory region         Used Size  Region Size  %age Used");
    for (name, _, length, used) in regions {
        let pct = if *length == 0 {
            0.0
        } else {
            *used as f64 * 100.0 / *length as f64
        };
        // ld's exact columns, so a build script that greps this table does
        // not care which linker printed it.
        println!(
            "{:>17} {:>13} {:>12} {:>9.2}%",
            format!("{name}:"),
            human_size(*used),
            human_size(*length),
            pct
        );
    }
}

fn human_size(bytes: u64) -> String {
    for (unit, scale) in [("GB", 1u64 << 30), ("MB", 1 << 20), ("KB", 1 << 10)] {
        if bytes >= scale && bytes.is_multiple_of(scale) {
            return format!("{} {unit}", bytes / scale);
        }
    }
    format!("{bytes} B")
}

fn check_exec_stack(
    files: &[FileRef<'_>],
    executable: bool,
    options: ExecStackOptions,
    diagnostics: &Diagnostics,
) -> Result<()> {
    if !executable || !options.warn || options.requested == Some(true) {
        return Ok(());
    }
    let culprits: Vec<&str> = files
        .iter()
        .filter(|obj| {
            obj.sections.iter().any(|section| {
                section.sh_flags & bald_elf::SHF_EXECINSTR != 0
                    && obj.section_name(section) == b".note.GNU-stack"
            })
        })
        .map(|obj| obj.name)
        .collect();
    let who = if culprits.is_empty() {
        "an input".to_string()
    } else {
        culprits.join(", ")
    };
    let what = format!(
        "{who}: requires executable stack (because the .note.GNU-stack section is executable)"
    );
    if options.error {
        anyhow::bail!("{what}");
    }
    diagnostics.warn(format_args!("{what}"));
    Ok(())
}

fn check_rwx_segments(
    segments: &[Segment],
    options: RwxSegmentOptions<'_>,
    diagnostics: &Diagnostics,
) -> Result<()> {
    if !options.warn {
        return Ok(());
    }
    for segment in segments {
        if segment.flags & (bald_elf::PF_W | bald_elf::PF_X) != bald_elf::PF_W | bald_elf::PF_X {
            continue;
        }
        let what = format!(
            "{}: LOAD segment at {:#x} has RWX permissions",
            options.output.display(),
            segment.vaddr
        );
        if options.error {
            anyhow::bail!("{what}");
        }
        diagnostics.warn(format_args!("{what}"));
    }
    Ok(())
}

fn report_link_warnings(
    files: &[FileRef<'_>],
    discarded: &[Option<Vec<bool>>],
    diagnostics: &Diagnostics,
) {
    // `.gnu.warning.SYM`: report a warning only when some other input
    // references the symbol, not merely because its defining object exists.
    for (symbol, text) in bald_layout_bin_names::link_warnings(files, discarded) {
        let referenced = files.par_iter().any(|object| {
            object.symbols[object.first_global.min(object.symbols.len())..]
                .iter()
                .any(|candidate| {
                    let tail = object.sym_name_tail(candidate);
                    candidate.is_undef()
                        && tail.starts_with(symbol)
                        && tail.get(symbol.len()) == Some(&0)
                })
        });
        if referenced {
            diagnostics.warn(format_args!("{}", text.trim_end_matches('\0')));
        }
    }
}

fn check_shared_objects<'link>(
    input_context: &InputContext<'link>,
    diagnostics: &Diagnostics,
    options: SharedObjectOptions<'_>,
    dsos: &[SharedObject<'link>],
    resolution: &Resolution<'link>,
    dynamic: Option<&DynInfo>,
) -> Result<()> {
    if !options.check_undefined || dsos.is_empty() {
        return Ok(());
    }
    let retained: rustc_hash::FxHashSet<&[u8]> = dynamic
        .into_iter()
        .flat_map(|dynamic| {
            dynamic.needed_off.iter().filter_map(|&offset| {
                let tail = dynamic.dynstr.get(offset as usize..)?;
                let end = tail
                    .iter()
                    .position(|&byte| byte == 0)
                    .unwrap_or(tail.len());
                tail.get(..end)
            })
        })
        .collect();
    check_shlib_undefined(
        input_context,
        diagnostics,
        options.dynamic_linker,
        options.library_paths,
        dsos,
        resolution,
        &retained,
    )
}

fn check_cross_references<'link>(
    files: &[FileRef<'link>],
    resolution: &Resolution<'link>,
    placements: &[&'link mut [Placement]],
    outsecs: &[OutputSection],
    rules: &[(bool, Vec<Vec<u8>>)],
) -> Result<()> {
    if rules.is_empty() {
        return Ok(());
    }
    bald_reloc::check_no_cross_refs(
        files,
        resolution,
        placements,
        &|output_section: u32| &outsecs[output_section as usize].name,
        rules,
    )
}

fn write_map(
    files: &[FileRef<'_>],
    resolution: &Resolution<'_>,
    layout: MapLayout<'_, '_>,
    options: MapOptions<'_>,
    output_transaction: &OutputTransaction,
) -> Result<()> {
    if options.path.is_none() && !options.print {
        return Ok(());
    }
    let map = render_map(files, resolution, layout);
    if let Some(path) = options.path {
        bald_output_io::write_artifact(path, map.as_bytes(), output_transaction)
            .with_context(|| format!("cannot write map file {}", path.display()))?;
    }
    if options.print {
        print!("{map}");
    }
    Ok(())
}
