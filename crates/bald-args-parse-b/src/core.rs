use super::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, InputScope, MachoArgs,
    OptimizationState, PathBuf, PeArgs, Result, parse_package_metadata, push_defsym, read_symbol_list,
};
use anyhow::bail;
use bald_args_state::{ParseAction, PrintRequest};
use bald_error::implementation::{literal, message as msg};
pub(super) struct State<'state, 'arg> {
    pub input: InputScope<'state, 'arg>,
    pub input_position: usize,
    pub input_group: u32,
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub macho: &'state mut MachoArgs,
    pub optimization: &'state mut OptimizationState,
    pub pe: &'state mut PeArgs,
}
pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    mut state: State<'_, 'arg>,
) -> Result<ParseAction> {
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        "--version-exports-section" => state.elf_dynamic.version_exports_section = Some(next(arg)?.to_owned()),
        s if s.starts_with("--version-exports-section=") => {
            state.elf_dynamic.version_exports_section = Some(s["--version-exports-section=".len()..].to_owned());
        }

        "-Bgroup" => {
            state.elf_link.z.flags.dt_flags_1 |= bald_elf_types::DF_1_GROUP;
            state.elf_link.set_unresolved(bald_args_elf::Unresolved::ReportAll);
        }
        "-O" => {
            state.macho.optimize = opt_level(next("-O")?, state.common.lld || state.common.llvm_grammar)?;
            state.optimization.merge_sections = state.macho.optimize != 0;
        }
        s if s.starts_with("-O") && s.len() > 2 => {
            state.macho.optimize = opt_level(&s[2..], state.common.lld || state.common.llvm_grammar)?;
            state.optimization.merge_sections = state.macho.optimize != 0;
        }
        "--no-accept-unknown-input-arch" | "--accept-unknown-input-arch" => {}
        "--enable-non-contiguous-regions-warnings" => {
            return Err(literal(
                "--enable-non-contiguous-regions-warnings is not implemented: Bald does not implement non-contiguous MEMORY-region placement",
            ));
        }
        "--disable-multiple-abs-defs" => {}
        "--warn-section-align" => diagnostics
            .warn(format_args!("--warn-section-align is ignored: bald does not report sections moved for alignment")),
        "--traditional-format" => diagnostics.warn(format_args!(
            "--traditional-format is ignored: bald writes its usual .eh_frame_hdr and merged tables"
        )),
        "--warn-multiple-gp" | "--warn-alternate-em" => {}
        "--target-help" => {
            return Ok(ParseAction::Print(PrintRequest::TargetHelp));
        }
        "-w" | "--no-warnings" => {
            // An explicitly selected ld64 driver has already read its fatal policy.
            if !state.macho.ld64_syntax || !diagnostics.warnings_are_errors() {
                diagnostics.silence();
            }
            state.common.no_warnings = diagnostics.silenced();
            if !state.common.lld && !state.macho.ld64_syntax {
                state.elf_link.noinhibit_exec = true;
                state.elf_link.undef_action = bald_args_elf::UndefAction::ReportOnly;
                diagnostics.allow_recovered_errors();
            }
        }
        "--verbose" => state.elf_link.verbose = true,
        // GNU ld's lexsup.c alias of --verbose, in every emulation.
        "--dll-verbose" if !state.common.lld => state.elf_link.verbose = true,
        s if s.starts_with("--verbose=") => {
            // lexsup.c: strtoul of the level, refusing anything left over.
            let level = &s["--verbose=".len()..];
            if !state.common.lld && bald_args_spelling::numbers::gnu_unsigned(level).is_none() {
                bail!("invalid number `{level}'");
            }
            state.elf_link.verbose = true;
        }
        "--gc-keep-exported" => state.elf_link.gc_keep_exported = true,
        "--ignore-unresolved-symbol" => state.elf_link.ignore_unresolved.push(next(arg)?.to_string()),
        s if s.starts_with("--ignore-unresolved-symbol=") => {
            state.elf_link.ignore_unresolved.push(s["--ignore-unresolved-symbol=".len()..].to_string())
        }
        "--default-symver" => state.elf_link.default_symver = true,
        "-d" if state.common.lld => {}
        "-d" | "-dc" | "-dp" | "--dc" | "--dp" | "--define-common" => {
            if state.common.lld {
                return Err(msg(format!("unknown argument: {arg}")));
            }
            state.elf_link.force_common = true
        }
        "--no-define-common" => {
            if state.common.lld {
                return Err(msg(format!("unknown argument: {arg}")));
            }
            state.elf_link.inhibit_common = true;
        }
        "-I" => {
            state.elf_layout.dynamic_linker = next("-I")?.to_string();
            state.elf_layout.dynamic_linker_given = true;
        }
        s if s.starts_with("-I") && s.len() > 2 => {
            state.elf_layout.dynamic_linker = s[2..].to_string();
            state.elf_layout.dynamic_linker_given = true;
        }
        "--print-output-format" => {
            state.common.information.print_output_format = true;
        }
        "--print-sysroot" => {
            return Ok(ParseAction::Print(PrintRequest::Sysroot(state.elf_link.sysroot.clone().unwrap_or_default())));
        }
        "--print-gc-sections" => {
            state.elf_link.print_gc_sections = true;
            state.elf_link.print_gc_sections_file = None;
        }
        s if s.starts_with("--print-gc-sections=") && state.common.lld => {
            let file = &s["--print-gc-sections=".len()..];
            state.elf_link.print_gc_sections = !file.is_empty();
            state.elf_link.print_gc_sections_file = (!matches!(file, "" | "-")).then(|| file.into());
        }
        "--no-print-gc-sections" => state.elf_link.print_gc_sections = false,
        "--start-stop" => state.elf_link.z.flags.symbols.start_stop_all = true,
        "--fatal-warnings" => {
            if !state.common.lld && !state.common.fatal_warnings {
                diagnostics.begin_fatal_warnings();
            }
            state.common.fatal_warnings = true;
        }
        "--no-fatal-warnings" => state.common.fatal_warnings = false,
        s if s == "--retain-symbols-file" || s.starts_with("--retain-symbols-file=") => {
            let path = if s == "--retain-symbols-file" { next(arg)? } else { &s["--retain-symbols-file=".len()..] };
            state.elf_link.retain_symbols = Some(read_symbol_list(
                &mut state.common.aux_files,
                state.common.chroot.as_deref(),
                path,
                &mut state.common.aux_hash,
                !state.common.lld,
            )?);
            bald_args_values::retain_mode(state.common, state.elf_link, true);
        }
        s if s.starts_with("--package-metadata=") => {
            let json = &s["--package-metadata=".len()..];
            state.elf_layout.package_metadata = parse_package_metadata(json, state.common.lld, diagnostics)?;
        }
        "--package-metadata" if !state.common.lld => state.elf_layout.package_metadata = None,
        "--ld-generated-unwind-info" | "--no-ld-generated-unwind-info" => {
            state.elf_layout.no_ld_generated_unwind_info = arg == "--no-ld-generated-unwind-info";
        }
        "--eh-frame-hdr" | "--no-eh-frame-hdr" => {
            state.elf_layout.eh_frame_hdr = arg == "--eh-frame-hdr";
            state.elf_layout.eh_frame_hdr_explicit = true;
        }
        "-nostdlib" => {
            state.pe.no_default_libraries = true;
            state.common.information.no_standard_libraries = true;
        }
        "--start-group" | "-(" => {
            state.input.lld_bracket(true, false);
            if state.input.set_in_group(true) && state.common.lld {
                return Err(msg(format!("{arg}: may not nest groups")));
            }
        }
        "--end-group" | "-)" => {
            state.input.lld_bracket(false, false);
            if !state.input.set_in_group(false) {
                return Err(msg(format!("{arg}: group ended before it began")));
            }
        }
        // GNU ld and lld keep one discard mode, so either undoes an earlier
        // -x; ld64's -X does nothing.
        "-X" | "--discard-locals" | "-discard-locals" => {
            state.common.temporaries = bald_args_common::Temporaries::None;
            state.common.discard_locals &= state.macho.ld64_syntax;
        }
        "--discard-none" => {
            state.common.temporaries = bald_args_common::Temporaries::All;
            state.common.discard_locals = false;
        }
        // -x keeps the static globals but discards all ordinary locals.
        // Every backend reads this shared setting once the input format is known.
        "-x" | "--discard-all" | "-discard-all" => state.common.discard_locals = true,
        "-m" => emulation(&mut state, next("-m")?)?,
        s if s.starts_with("-m") && s.len() > 2 => emulation(&mut state, &s[2..])?,
        "-z" => z_option(diagnostics, next("-z")?, &mut state)?,
        s if s.starts_with("-z") && s.len() > 2 => z_option(diagnostics, &s[2..], &mut state)?,
        "--pack-dyn-relocs" => pack_dyn_relocs(state.elf_link, next(arg)?)?,
        s if s.starts_with("--pack-dyn-relocs=") => pack_dyn_relocs(state.elf_link, &s["--pack-dyn-relocs=".len()..])?,
        "-u" | "--undefined" => state.elf_dynamic.undefined.push(next(arg)?.into()),
        "--require-defined" => {
            let name = next(arg)?.to_string();
            state.elf_dynamic.require_defined.push(name.clone());
            state.elf_dynamic.undefined.push(name.into());
        }
        "--exclude-libs" => {
            let v = next(arg)?;
            state.elf_dynamic.exclude_libs.extend(v.split([',', ':']).map(str::to_string));
        }
        "-init" | "--init" => state.common.init = Some(next(arg)?.to_string()),
        "-fini" | "--fini" => state.elf_link.fini = Some(next(arg)?.to_string()),
        "--incremental" => state.elf_link.set_incremental(true),
        "--no-incremental" => state.elf_link.set_incremental(false),
        "-Map" | "--Map" => {
            state.common.select_map_file(state.diagnostics, next(arg)?);
            if state.common.map_file.is_none() && !state.common.lld && !state.common.llvm_grammar {
                diagnostics.warn(format_args!("no file/directory name provided for map output; ignored"));
            }
        }
        s if s.starts_with("-Map=") => {
            state.common.select_map_file(state.diagnostics, &s["-Map=".len()..]);
            if state.common.map_file.is_none() && !state.common.lld && !state.common.llvm_grammar {
                diagnostics.warn(format_args!("no file/directory name provided for map output; ignored"));
            }
        }
        "-M" | "--print-map" => {
            state.common.map_file = None;
            state.diagnostics.print_map = true;
        }
        // ld64 and GNU ld both spell "name each input as it is read" -t;
        // GNU ld names the archive members it extracts too under -t -t.
        "-t" | "--trace" => state.common.trace = state.common.trace.saturating_add(1),
        "-why_load" | "-whyload" => state.macho.why_load = true,
        // GNU -Ur also binds start/stop symbols within this partial output.
        "-r" | "--relocatable" | "-i" | "-Ur" => {
            if state.macho.ld64_syntax || state.macho.output_option.is_some() {
                state.common.shared = false;
                state.macho.bundle = false;
            } else if !state.common.lld && (state.common.shared || state.elf_layout.pie) {
                return Err(literal("-r and -shared/-pie may not be used together"));
            }
            state.macho.static_executable = false;
            state.elf_link.relocatable_constructors |= arg == "-Ur";
            state.common.relocatable = true;
        }
        "--allow-multiple-definition" | "-z,muldefs" => state.elf_link.z.allow_multiple_def = true,
        "--defsym" => push_defsym(
            state.elf_dynamic,
            next(arg)?,
            state.common.lld,
            state.input_position,
            state.input_group,
            diagnostics,
        )?,
        "-plugin" => state.elf_link.set_plugin(next("-plugin")?.to_string(), state.common.lld),
        "--sysroot" => state.elf_link.sysroot = Some(PathBuf::from(next(arg)?)),
        "-dynamic-linker" | "--dynamic-linker" => {
            state.elf_layout.dynamic_linker = next(arg)?.to_string();
            state.elf_layout.dynamic_linker_given = true;
        }
        "--relax" => state.optimization.relax = true,
        "--no-relax" => state.optimization.relax = false,
        "--relax-gp" => state.optimization.relax_gp = true,
        "--no-relax-gp" => state.optimization.relax_gp = false,
        "--as-needed" => state.input.set_as_needed(true),
        "--no-as-needed" => state.input.set_as_needed(false),
        "--whole-archive" => state.input.set_whole_archive(true),
        "--no-whole-archive" => state.input.set_whole_archive(false),
        "--push-state" => state.input.push_state(),
        "--pop-state" => {
            if !state.input.pop_state() {
                return Err(literal("--pop-state has no matching --push-state"));
            }
        }
        s if s == "--fix-cortex-a53-843419" || s.starts_with("--fix-cortex-a53-843419=") => {
            state.optimization.fix_cortex_a53_843419 = true;
            state.optimization.fix_cortex_a53_843419_adr = match s.split_once('=') {
                None | Some((_, "full" | "adr")) => true,
                Some((_, "adrp")) => false,
                Some((_, other)) => {
                    bail!("--fix-cortex-a53-843419: expected full, adr or adrp, got `{other}'")
                }
            };
        }
        "--target1-rel" => state.optimization.arm.target1_rel = true,
        "--target1-abs" => state.optimization.arm.target1_rel = false,
        s if s == "--target2" || s.starts_with("--target2=") => {
            let value = match s.strip_prefix("--target2=") {
                Some(value) => value,
                None => next(s)?,
            };
            state.optimization.arm.target2 = Some(match value {
                "rel" => bald_args_elf::ArmTarget2::Rel,
                "abs" => bald_args_elf::ArmTarget2::Abs,
                "got-rel" => bald_args_elf::ArmTarget2::GotRel,
                other => bail!("--target2: expected rel, abs or got-rel, got `{other}'"),
            })
        }
        "--fix-v4bx" => state.optimization.arm.fix_v4bx = bald_args_elf::FixV4bx::Rewrite,
        "--fix-v4bx-interworking" => state.optimization.arm.fix_v4bx = bald_args_elf::FixV4bx::Interworking,
        "--long-plt" => state.optimization.arm.long_plt = true,
        "--pic-veneer" => state.optimization.arm.pic_veneer = true,
        "--no-long-plt" => state.optimization.arm.long_plt = false,
        "--fix-arm1176" => state.optimization.arm.fix_arm1176 = true,
        "--fix-cortex-a8" => state.optimization.arm.fix_cortex_a8 = Some(true),
        "--cmse-implib" => state.elf_link.cmse_implib = true,
        "--in-implib" => state.elf_link.in_implib = Some(next(arg)?.into()),
        s if s.starts_with("--in-implib=") => state.elf_link.in_implib = Some(s[12..].into()),
        s if s.starts_with("--vfp11-denorm-fix=") => {
            use bald_aarch64_errata_types::Vfp11Fix;
            state.optimization.arm.vfp11 = match &s[19..] {
                "none" => Vfp11Fix::None,
                "scalar" => Vfp11Fix::Scalar,
                "vector" => Vfp11Fix::Vector,
                other => return Err(msg(format!("unrecognized VFP11 fix type '{other}'"))),
            };
        }
        s if s == "--fix-stm32l4xx-629360" || s.starts_with("--fix-stm32l4xx-629360=") => {
            use bald_aarch64_errata_types::Stm32l4xxFix;
            state.optimization.arm.stm32l4xx = match s.strip_prefix("--fix-stm32l4xx-629360=") {
                Some("none") => Stm32l4xxFix::None,
                None | Some("default") => Stm32l4xxFix::Default,
                Some("all") => Stm32l4xxFix::All,
                Some(other) => bail!("unrecognized STM32L4XX fix type '{other}'"),
            };
        }
        "--no-fix-cortex-a8" => state.optimization.arm.fix_cortex_a8 = Some(false),
        "--no-fix-arm1176" => state.optimization.arm.fix_arm1176 = false,
        "--merge-exidx-entries" => state.optimization.arm.merge_exidx = true,
        "--no-merge-exidx-entries" => state.optimization.arm.merge_exidx = false,
        "--use-blx" => {}
        "--no-fix-cortex-a53-843419" => state.optimization.fix_cortex_a53_843419 = false,
        "--fix-cortex-a53-835769" => state.optimization.fix_cortex_a53_835769 = true,
        "--no-fix-cortex-a53-835769" => state.optimization.fix_cortex_a53_835769 = false,
        "-EL" => state.optimization.big_endian = Some(false),
        "-EB" => state.optimization.big_endian = Some(true),
        "--be8" => state.optimization.arm_be8 = Some(true),
        "--be32" => state.optimization.arm_be8 = Some(false),
        _ => return Ok(ParseAction::Unrecognized),
    }
    Ok(ParseAction::Handled)
}
fn pack_dyn_relocs(link: &mut ElfLinkState, mode: &str) -> Result<()> {
    link.z.android_packed_relocs = matches!(mode, "android" | "android+relr");
    link.z.pack_dyn_relr = match mode {
        "relr" | "android+relr" => true,
        "none" | "android" => false,
        other => return Err(msg(format!("unsupported --pack-dyn-relocs mode: {other}"))),
    };
    Ok(())
}
/// A `-O` level: lld accepts 0 through 3 (larger values act as 3).
fn opt_level(level: &str, lld: bool) -> Result<u8> {
    let number = if lld {
        bald_args_spelling::numbers::llvm_signed(level, 10).map(|n| n as u64)
    } else {
        Some(bald_args_spelling::numbers::strtoul(level).0.unwrap_or(0))
    };
    number.map(|level| level.min(3) as u8).ok_or_else(|| msg(format!("-O: expected a number, got {level:?}")))
}
fn emulation(state: &mut State<'_, '_>, emulation: &str) -> Result<()> {
    // GNU ld's ldemul_choose_mode drops a leading "gld".
    let emulation = if state.common.lld { emulation } else { emulation.strip_prefix("gld").unwrap_or(emulation) };
    let selected = match bald_args_values::emulation(emulation) {
        Ok(selected) => {
            let target = selected.target;
            if state.common.lld && target.is_some() == state.pe.lld_mingw {
                state.optimization.emulation_error = Some(format!("unknown emulation: {emulation}"));
                return Ok(());
            }
            if !state.common.lld && target.is_some() {
                state.pe.machine = None;
            }
            state.optimization.emulation = target;
            state.optimization.osabi = selected.osabi;
            state.optimization.emulation_error = None;
            selected
        }
        Err(error) => {
            state.optimization.emulation_error = Some(error.to_string());
            return Ok(());
        }
    };
    state.optimization.arm.bare_metal = selected.bare_metal;
    if let Some(machine) = selected.pe_machine {
        state.pe.machine = Some(machine);
    }
    Ok(())
}
fn z_option(diagnostics: &bald_args_diagnostics::Diagnostics, value: &str, state: &mut State<'_, '_>) -> Result<()> {
    let (link, lld) = (&mut *state.elf_link, state.common.lld);
    if lld && value == "lrodata-after-bss" {
        state.elf_layout.control.lrodata_after_bss = true;
        return Ok(());
    }
    if lld && state.optimization.memtag.z_keyword(value)? {
        return Ok(());
    }
    if (lld && bald_args_values::lld_ignores_z(value)) || (!lld && value == "nognustack") {
        if lld {
            diagnostics.warn(format_args!("unknown -z value: {value}"));
        } else {
            link.ignored_z.push(value.to_owned());
        }
        return Ok(());
    }
    use bald_args_targets::TargetOption as Target;
    if let Some(name) = bald_args_targets::option(value)
        && (!lld || !matches!(name.family(), bald_args_targets::Family::X86 | bald_args_targets::Family::X86_64))
        && (lld
            || !matches!(
                name,
                Target::PauthReport | Target::Zicfiss | Target::ZicfissReport | Target::ZicfilpUnlabeledReport
            ))
    {
        link.target_options.retain(|&item| item != name);
        if !lld
            || !matches!(value, "gcs=implicit" | "zicfilp=implicit" | "zicfiss=implicit") && !value.ends_with("=none")
        {
            link.target_options.push(name);
        }
    }
    if value.starts_with("zicfilp=") {
        if lld && !matches!(value, "zicfilp=never" | "zicfilp=implicit" | "zicfilp=unlabeled" | "zicfilp=func-sig") {
            return Err(msg(format!("unknown -z {value} value")));
        }
        return Ok(());
    }
    bald_args_values::handle_z_with_warning(value, &mut link.z, lld, |value| {
        if lld {
            diagnostics.warn(format_args!("unknown -z value: {value}"));
        } else {
            link.ignored_z.push(value.to_owned());
        }
    })?;
    if value == "undefs" {
        link.unresolved =
            bald_args_elf::Unresolved::IgnoreInObjectFiles.with_shlib_undefined(link.allow_shlib_undefined);
    } else if value == "defs" {
        link.set_no_undefined();
    }
    Ok(())
}
