use super::{
    CommonState, DiagnosticsState, ElfLayoutState, InputState, PathBuf, Result, SectionOrder, bail,
    parse_compress_rule, parse_u64, read_symbol_list,
};
use bald_args_elf::ElfOnlyOption;

pub(super) struct State<'state, 'arg> {
    pub input: &'state mut InputState<'arg>,
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_layout: &'state mut ElfLayoutState,
}

pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_, 'arg>,
) -> Result<bool> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        "--no-rosegment" => {
            state.elf_layout.rosegment = false;
            state.elf_layout.control.gnu_rosegment = false;
        }
        "--rosegment" => {
            state.elf_layout.rosegment = true;
            state.elf_layout.control.gnu_rosegment = !state.common.mode.lld();
        }
        "--ignore-data-address-equality" => state.elf_layout.ignore_data_address_equality = true,
        "--apply-dynamic-relocs" => state.elf_layout.content.apply_dynamic_relocs = Some(true),
        "--no-apply-dynamic-relocs" => state.elf_layout.content.apply_dynamic_relocs = Some(false),
        // lld's self-check that applied addends match their dynamic
        // relocations; bald writes them from one value, so it has nothing to check.
        "--check-dynamic-relocations" | "--no-check-dynamic-relocations" if state.common.mode.lld() => {}
        "--zero-to-bss" => state.elf_layout.content.zero_to_bss = true,
        "--relocatable-merge-sections" => state.elf_layout.content.relocatable_merge_sections = true,
        "--discard-section" => {
            let name = next(arg)?.to_string();
            let names = &mut state.elf_layout.content.discard_sections;
            if !names.contains(&name) {
                names.push(name);
            }
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::DiscardSection);
        }
        "--no-discard-section" => {
            let name = next(arg)?;
            state.elf_layout.content.discard_sections.retain(|n| n != name);
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::NoDiscardSection);
        }
        "--warn-symbol-ordering" => state.elf_layout.warn_symbol_ordering = true,
        "--no-warn-symbol-ordering" => state.elf_layout.warn_symbol_ordering = false,
        "--section-ordering-file" => {
            let path = next(arg)?;
            section_ordering(state.common, state.elf_layout, path)?;
        }
        s if s.starts_with("--section-ordering-file=") => {
            section_ordering(state.common, state.elf_layout, &s["--section-ordering-file=".len()..])?;
        }
        "--symbol-ordering-file" => {
            state.elf_layout.symbol_order_file = true;
            state.elf_layout.symbol_order = read_symbol_list(
                &mut state.common.aux_files,
                state.common.chroot.as_deref(),
                next(arg)?,
                &mut state.common.aux_hash,
                false,
            )?
        }
        s if s.starts_with("--symbol-ordering-file=") => {
            state.elf_layout.symbol_order_file = true;
            state.elf_layout.symbol_order = read_symbol_list(
                &mut state.common.aux_files,
                state.common.chroot.as_deref(),
                &s["--symbol-ordering-file=".len()..],
                &mut state.common.aux_hash,
                false,
            )?
        }
        // Deliberately disturb the order of input sections within their
        // output section: what a build does to find code that depends on
        // a layout nothing promised.
        "--reverse-sections" => state.elf_layout.section_order = SectionOrder::Reverse,
        "--shuffle-sections" if state.common.mode.lld() => shuffle(next(arg)?, state.elf_layout, true)?,
        "--shuffle-sections" => state.elf_layout.section_order = SectionOrder::Shuffle(0),
        s if s.starts_with("--shuffle-sections=") => {
            shuffle(&s["--shuffle-sections=".len()..], state.elf_layout, state.common.mode.lld())?
        }
        // --compress-sections=<glob>=<zlib|zstd|none>: the general form
        // of --compress-debug-sections. Last matching rule wins, as in
        // lld.
        s if s.starts_with("--compress-sections=") => {
            state.elf_layout.compress_rules.push(parse_compress_rule(diagnostics, &s["--compress-sections=".len()..])?)
        }
        "--compress-sections" => state.elf_layout.compress_rules.push(parse_compress_rule(diagnostics, next(arg)?)?),
        // These diagnostics write separate reports without changing the output.
        "--time-trace" => {
            state.common.time_trace_on = true;
            state.common.time_trace = None;
        }
        s if s.starts_with("--time-trace=") => {
            state.common.time_trace_on = true;
            state.common.time_trace = bald_driver_options::report_path(&s["--time-trace=".len()..]);
        }
        "--time-trace-file" => {
            state.common.time_trace_on = true;
            state.common.time_trace = bald_driver_options::report_path(next(arg)?);
        }
        s if s.starts_with("--time-trace-file=") => {
            state.common.time_trace_on = true;
            state.common.time_trace = bald_driver_options::report_path(&s["--time-trace-file=".len()..]);
        }
        "--time-trace-granularity" => {
            state.common.time_trace_granularity =
                trace_granularity(next(arg)?, state.common.llvm_grammar || state.common.mode.lld())?;
        }
        s if s.starts_with("--time-trace-granularity=") => {
            state.common.time_trace_granularity = trace_granularity(
                &s["--time-trace-granularity=".len()..],
                state.common.llvm_grammar || state.common.mode.lld(),
            )?;
        }
        "--print-archive-stats" => state.diagnostics.print_archive_stats = bald_driver_options::report_path(next(arg)?),
        s if s.starts_with("--print-archive-stats=") => {
            state.diagnostics.print_archive_stats =
                bald_driver_options::report_path(&s["--print-archive-stats=".len()..])
        }
        "--print-dependencies" | "-print-dependencies" => state.diagnostics.print_dependencies = true,
        "--why-extract" => state.diagnostics.why_extract = bald_driver_options::report_path(next(arg)?),
        s if s.starts_with("--why-extract=") => {
            state.diagnostics.why_extract = bald_driver_options::report_path(&s["--why-extract=".len()..])
        }
        "--print-symbol-counts" => {
            state.diagnostics.print_symbol_counts = Some(PathBuf::from(next(arg)?));
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::PrintSymbolCounts);
        }
        s if s.starts_with("--print-symbol-counts=") => {
            state.diagnostics.print_symbol_counts = Some(PathBuf::from(&s["--print-symbol-counts=".len()..]));
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::PrintSymbolCounts);
        }
        "--separate-debug-file" => state.diagnostics.separate_debug_on = true,
        s if s.starts_with("--separate-debug-file=") => {
            state.diagnostics.separate_debug_on = true;
            state.diagnostics.separate_debug_file = Some(PathBuf::from(&s["--separate-debug-file=".len()..]));
        }
        "--repro" | "-repro" => state.common.repro = true,
        // The root was found before parsing began (`bald_chroot::prescan`),
        // so that it covers files named earlier on the line.
        "--chroot" | "-chroot" => {
            next(arg)?;
        }
        // mold's --detach releases the build before writing the separate
        // debug file. bald's .gnu_debuglink CRC is computed from the finished
        // debug image, so the image exists before the main output is final;
        // all a detach could move is its write, whose failure could then no
        // longer be reported. Both spellings describe the same output.
        "--detach" | "-detach" | "--no-detach" | "-no-detach" => {}
        "--reproduce" => state.common.reproduce = Some(PathBuf::from(next(arg)?)),
        s if s.starts_with("--reproduce=") => state.common.reproduce = Some(PathBuf::from(&s["--reproduce=".len()..])),
        "--gdb-index" => state.diagnostics.gdb_index = true,
        "--no-gdb-index" => state.diagnostics.gdb_index = false,
        "--debug-names" => state.diagnostics.debug_names = true,
        "--no-debug-names" => state.diagnostics.debug_names = false,
        "--why-live" => state.diagnostics.why_live.push(next(arg)?.to_string()),
        s if s.starts_with("--why-live=") => state.diagnostics.why_live.push(s["--why-live=".len()..].to_string()),
        "--detect-odr-violations" => bail!(
            "--detect-odr-violations is not implemented: it compares the debug \
                 info of duplicate definitions, which is a check on the compiler's \
                 output rather than on the link"
        ),
        // --start-lib/--end-lib: the objects between them join the link
        // the way archive members do — only if they resolve something.
        // rustc's lld invocations bracket rlib objects this way.
        "--start-lib" => {
            state.input.lld_bracket(true, true);
            state.input.groups += 1;
            state.input.lazy_objects = true;
        }
        "--end-lib" => {
            state.input.lld_bracket(false, true);
            state.input.lazy_objects = false;
        }
        // As in GNU ld and lld, both also stop linking against shared
        // libraries from here on (-Bstatic): one unaligned segment is no
        // image for a loader to map.
        "-N" | "--omagic" => {
            bald_args_values::magic_mode(state.elf_layout, state.common.mode.lld(), true, true);
            state.input.link_static = true;
        }
        "-n" | "--nmagic" => {
            bald_args_values::magic_mode(state.elf_layout, state.common.mode.lld(), false, true);
            state.input.link_static = true;
        }
        "--no-omagic" => bald_args_values::magic_mode(state.elf_layout, state.common.mode.lld(), true, false),
        _ => return Ok(false),
    }
    Ok(true)
}

fn shuffle(value: &str, layout: &mut ElfLayoutState, lld: bool) -> Result<()> {
    let seed = |text: &str| {
        bald_args_spelling::numbers::llvm_signed(text, 0)
            .map(|n| n as u64)
            .ok_or_else(|| anyhow::anyhow!("--shuffle-sections: bad seed {text}"))
    };
    layout.section_order = match value.split_once('=') {
        Some((glob, value)) => {
            if glob.is_empty() {
                bail!("--shuffle-sections: expected nonempty section glob");
            }
            let mut rules = match &layout.section_order {
                SectionOrder::ShuffleMatching(rules) => rules.to_vec(),
                SectionOrder::Input
                | SectionOrder::Reverse
                | SectionOrder::Shuffle(_)
                | SectionOrder::SortByName
                | SectionOrder::SortByAlignment => Vec::new(),
            };
            rules.push((glob.into(), seed(value)?));
            SectionOrder::ShuffleMatching(rules.into())
        }
        None if !lld => SectionOrder::Shuffle(seed(value)?),
        None => bail!("--shuffle-sections: expected <section_glob>=<seed>"),
    };
    Ok(())
}

fn trace_granularity(value: &str, llvm: bool) -> Result<u64> {
    if llvm {
        bald_args_spelling::numbers::llvm_signed(value, 10)
            .map(|v| v as u64)
            .ok_or_else(|| anyhow::anyhow!("--time-trace-granularity: expected a decimal number, got {value}"))
    } else {
        parse_u64(value).map_err(anyhow::Error::msg)
    }
}

fn section_ordering(common: &mut CommonState, layout: &mut ElfLayoutState, path: &str) -> Result<()> {
    let order = bald_args_script::read_section_ordering(
        &mut common.aux_files,
        common.chroot.as_deref(),
        path,
        &mut common.aux_hash,
        common.mode.lld(),
    )?;
    layout.section_ordering = order.lines;
    layout.section_ordering_script = order.script;
    Ok(())
}
