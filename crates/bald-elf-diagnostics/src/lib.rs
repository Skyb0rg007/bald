use anyhow::{Context, Result};
use bald_elf_driver_inputs::check_shlib_undefined;
use bald_elf_reports::{render_map, report_symbol_uses};
use bald_output_apply_types::RelocationLayout;
use bald_output_build::{
    CompressionLayout, JobLayout, apply_compressed_sections, compress_sections,
};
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
    layout: &mut bald_layout_types::Layout<'link>,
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
    // -y/--trace-symbol and --cref: who defines a name and who reaches for
    // it. Both are one walk over the input symbol tables, taken only when
    // asked for, so a link that wants neither pays nothing.
    if !post_layout.symbol_uses.trace.is_empty() || post_layout.symbol_uses.cross_reference {
        report_symbol_uses(
            files,
            post_layout.symbol_uses.trace,
            post_layout.symbol_uses.cross_reference,
        );
    }

    // --print-memory-usage: what the script's MEMORY regions hold, in the
    // table ld prints, so a firmware build can watch its flash fill up.
    if post_layout.print_memory_usage && !layout.script_regions.is_empty() {
        println!("Memory region         Used Size  Region Size  %age Used");
        for (name, _, length, used) in &layout.script_regions {
            let human = |n: u64| -> String {
                for (unit, scale) in [("GB", 1u64 << 30), ("MB", 1 << 20), ("KB", 1 << 10)] {
                    if n >= scale && n.is_multiple_of(scale) {
                        return format!("{} {unit}", n / scale);
                    }
                }
                format!("{n} B")
            };
            let pct = if *length == 0 {
                0.0
            } else {
                *used as f64 * 100.0 / *length as f64
            };
            // ld's exact columns, so a build script that greps this table
            // does not care which linker printed it.
            println!(
                "{:>17} {:>13} {:>12} {:>9.2}%",
                format!("{name}:"),
                human(*used),
                human(*length),
                pct
            );
        }
    }

    // An executable stack and an RWX segment are both things a build wants
    // to hear about — ld warns about them by default and so does this, with
    // the error forms failing the link.
    if layout.stack_exec
        && post_layout.exec_stack.warn
        && post_layout.exec_stack.requested != Some(true)
    {
        let culprits: Vec<&str> = files
            .iter()
            .filter(|obj| {
                obj.sections.iter().any(|s| {
                    s.sh_flags & bald_elf::SHF_EXECINSTR != 0
                        && obj.section_name(s) == b".note.GNU-stack"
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
        if post_layout.exec_stack.error {
            anyhow::bail!("{what}");
        }
        diagnostics.warn(format_args!("{what}"));
    }
    if post_layout.rwx_segments.warn {
        for seg in &layout.segments {
            if seg.flags & (bald_elf::PF_W | bald_elf::PF_X) != bald_elf::PF_W | bald_elf::PF_X {
                continue;
            }
            let what = format!(
                "{}: LOAD segment at {:#x} has RWX permissions",
                post_layout.rwx_segments.output.display(),
                seg.vaddr
            );
            if post_layout.rwx_segments.error {
                anyhow::bail!("{what}");
            }
            diagnostics.warn(format_args!("{what}"));
        }
    }

    // `.gnu.warning.SYM`: a message an object asked the linker to deliver
    // when something references SYM — how glibc says a function is
    // dangerous. Nothing to do unless an input carried one, which is what
    // the list being empty means.
    let link_warnings = bald_layout_bin_names::link_warnings(files, discarded);
    if !link_warnings.is_empty() {
        for (sym, text) in &link_warnings {
            // Referenced, not merely present: the object that carries the
            // warning also defines the symbol, so its own definition must
            // not set it off.
            let referenced = files.par_iter().any(|obj| {
                obj.symbols[obj.first_global.min(obj.symbols.len())..]
                    .iter()
                    // `sym_name_tail` runs to the end of the string table,
                    // so the name is its NUL-terminated prefix.
                    .any(|s| {
                        let tail = obj.sym_name_tail(s);
                        s.is_undef() && tail.starts_with(sym) && tail.get(sym.len()) == Some(&0)
                    })
            });
            if referenced {
                diagnostics.warn(format_args!("{}", text.trim_end_matches('\0')));
            }
        }
    }

    // --no-allow-shlib-undefined (the default for an executable): a library
    // on the line that needs a symbol nobody defines would fail to bind at
    // load time, so it fails here instead.
    if post_layout.shared_objects.check_undefined && !dsos.is_empty() {
        let retained: rustc_hash::FxHashSet<&[u8]> = layout
            .dynamic
            .iter()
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
            post_layout.shared_objects.dynamic_linker,
            post_layout.shared_objects.library_paths,
            dsos,
            resolution,
            &retained,
        )?;
    }

    // A script's NOCROSSREFS: check it now that every section has an output
    // section, and before a byte is written. Only a script that asked for
    // the check pays for it.
    if !post_layout.no_cross_refs.is_empty() {
        let outsecs = &layout.outsecs;
        bald_reloc::check_no_cross_refs(
            files,
            resolution,
            &layout.placements,
            &|osec: u32| &outsecs[osec as usize].name,
            post_layout.no_cross_refs,
        )?;
    }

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

    if post_layout.map.path.is_some() || post_layout.map.print {
        let map = render_map(files, resolution, layout);
        if let Some(path) = post_layout.map.path {
            bald_output_io::write_artifact(path, map.as_bytes(), output_transaction)
                .with_context(|| format!("cannot write map file {}", path.display()))?;
        }
        if post_layout.map.print {
            print!("{map}");
        }
    }
    Ok(debug_blobs)
}
