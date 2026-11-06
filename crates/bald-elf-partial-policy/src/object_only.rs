//! GNU mixed LTO partial links carry a second, native-only ET_REL object.
use anyhow::{Context, Result};
use bald_args_elf::LinkArgs;
use bald_elf_types::{SHF_EXCLUDE, SHT_GNU_OBJECT_ONLY};
use bald_input_types::FileRef;
use bald_layout_bin_types::Bin;
use bald_layout_script_types::ScriptWrite;

/// Package only selected native inputs; unclaimed fat-LTO fallbacks remain in
/// the outer object but must never be copied into its native-only payload.
/// The caller supplies input order, including native payloads of nested links.
#[cold]
pub fn append<'link>(
    args: &LinkArgs<'_, '_>,
    native: Vec<FileRef<'link>>,
    files: &[FileRef<'link>],
    bin: &mut Bin<'link>,
    script_data: &mut Vec<ScriptWrite>,
    write: impl FnOnce(&LinkArgs<'_, '_>, Vec<FileRef<'link>>) -> Result<Vec<u8>>,
) -> Result<()> {
    if native.is_empty() {
        return Ok(());
    }
    let directory = tempfile::Builder::new()
        .prefix("bald-object-only-")
        .tempdir()
        .context("cannot create native-only partial-link directory")?;
    let mut common = args.common.clone();
    let mut elf = args.elf.clone();
    common.output = directory.path().join("native.o");
    common.output_name = common.output.clone();
    common.map_file = None;
    common.stats = false;
    common.time_trace = None;
    common.dependency_file = None;
    common.reproduce = None;
    common.aux_files.clear();
    common.trace = 0;
    common.fork = false;
    common.quick_exit = false;
    common.fatal_warnings = false;
    common.no_warnings = true;
    // GNU's object-only pass resets its statement tree, then links selected
    // native files as whole inputs. It neither replays scripts nor runs GC.
    elf.layout.gc_sections = false;
    elf.layout.section_start.clear();
    elf.script.script_sections = None;
    elf.script.cli_script_order = None;
    elf.script.script_position = None;
    elf.script.defsyms_only = false;
    elf.script.replaces_default_script = false;
    elf.dynamic.defsyms.clear();
    elf.dynamic.defsym_aliases.clear();
    elf.dynamic.extraction_definitions.clear();
    elf.dynamic.undefined.clear();
    elf.dynamic.require_defined.clear();
    elf.dynamic.undefined_glob.clear();
    elf.dynamic.wrap_script_reads.clear();
    elf.layout.print_icf_sections = false;
    elf.linking.incremental = false;
    elf.linking.print_gc_sections = false;
    elf.linking.print_gc_sections_file = None;
    elf.linking.no_cross_refs.clear();
    elf.diagnostics.print_map = false;
    elf.diagnostics.why_live.clear();
    elf.diagnostics.print_symbol_order = None;
    elf.diagnostics.trace_symbols.clear();
    elf.diagnostics.cref = false;
    elf.diagnostics.print_dependencies = false;
    elf.diagnostics.why_extract = None;
    elf.diagnostics.print_archive_stats = None;
    elf.diagnostics.print_symbol_counts = None;
    elf.diagnostics.gdb_index = false;
    elf.diagnostics.debug_names = false;
    elf.diagnostics.separate_debug_file = None;
    let payload = write(&LinkArgs { common: &common, elf: &elf }, native)?;
    // INSERT/default-preceding scripts give default outputs separate IDs.
    // Replacement must use the existing metadata ID and clear its writes.
    let section = match bin.outsecs.by_name.get(b".gnu_object_only".as_slice()).copied() {
        Some(section) => section,
        None => bin.outsecs.get_default_sec(b".gnu_object_only", SHF_EXCLUDE, SHT_GNU_OBJECT_ONLY),
    };
    // Replace contributions to the canonical container. A script-renamed
    // copy is ordinary output data and keeps its bytes and explicit writes.
    for (file, placements) in files.iter().zip(&mut bin.placements) {
        for (header, placement) in file.sections.iter().zip(placements.iter_mut()) {
            if header.sh_type == SHT_GNU_OBJECT_ONLY && placement.out_sec.output_section() == Some(section) {
                placement.out_sec = bald_layout_placement::DROPPED;
            }
        }
    }
    bin.script_fills.retain(|fill| fill.out_sec != section);
    // Explicit BYTE/LONG data is applied after fills by the partial writer.
    // It belongs to the replaced metadata, not the newly embedded ELF image.
    script_data.retain(|write| write.out_sec != section);
    if !bin.script_aux.order().is_empty() && !bin.script_aux.order().contains(&section) {
        let mut order = bin.script_aux.order().to_vec();
        order.push(section);
        bin.script_aux.set_order(order);
    }
    let output = &mut bin.outsecs.secs[section];
    output.flags = SHF_EXCLUDE;
    output.sh_type = SHT_GNU_OBJECT_ONLY;
    output.align = 1;
    output.addr = 0;
    output.entsize = 0;
    output.size = payload.len() as u64;
    bin.script_fills.push(ScriptWrite { out_sec: section, offset: 0, len: payload.len() as u64, pattern: payload });
    Ok(())
}
