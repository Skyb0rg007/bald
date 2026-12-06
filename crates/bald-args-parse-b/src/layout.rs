use super::{
    CommonState, DiagnosticsState, ElfDynamicState, ElfLayoutState, ElfLinkState, OptimizationState, Result,
    parse_hash_style, parse_section_address, parse_section_start, parse_unresolved,
};
use bald_args_elf::ElfOnlyOption;
use bald_error::implementation::{literal, message};
pub(super) struct State<'state> {
    pub input_position: usize,
    pub common: &'state mut CommonState,
    pub diagnostics: &'state mut DiagnosticsState,
    pub elf_dynamic: &'state mut ElfDynamicState,
    pub elf_layout: &'state mut ElfLayoutState,
    pub elf_link: &'state mut ElfLinkState,
    pub optimization: &'state mut OptimizationState,
}
pub(super) fn handle<'arg, I: Iterator<Item = &'arg str>>(
    diagnostics: &bald_args_diagnostics::Diagnostics,
    arg: &str,
    argv: &mut I,
    state: State<'_>,
) -> Result<bool> {
    let position = if state.common.mode.lld() { 0 } else { state.input_position };
    let mut next = |flag: &str| bald_args_values::required_value(argv, flag);
    match arg {
        s if s.starts_with("--unique=") => {
            if state.common.mode.lld() {
                return Err(message(format!("unknown argument: {s}")));
            }
            state.elf_layout.unique = Some(s["--unique=".len()..].to_string())
        }
        "--section-order" => {
            state.elf_layout.control.section_order = bald_layout_control::parse_section_order(next(arg)?)?;
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::SectionOrder);
        }
        "--section-align" => {
            state.elf_layout.control.section_align.push(bald_layout_control::parse_section_align(next(arg)?)?);
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::SectionAlign);
        }
        "--physical-image-base" => {
            state.elf_layout.control.physical_image_base =
                Some(bald_layout_control::parse_number("--physical-image-base", next(arg)?)?);
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::PhysicalImageBase);
        }
        "--filler" => {
            state.elf_layout.control.filler = Some(bald_layout_control::parse_filler(next(arg)?)?);
            state.elf_layout.content.explicit_elf_option = Some(ElfOnlyOption::Filler);
        }
        "--unique" => state.optimization.unique_orphans = true,
        "--lto" => {
            return Err(literal(
                "--lto is not implemented: silently discarding an LTO code-generation policy can change the program",
            ));
        }
        "--plugin-opt" | "-plugin-opt" => {
            state.elf_link.push_plugin_option(next(arg)?.to_string(), state.common.mode.lld())
        }
        "--hash-size" => {
            let text = next(arg)?;
            if !state.common.mode.lld() && !bald_args_spelling::numbers::strtoul(text).0.is_some_and(|n| n != 0) {
                return Err(literal("--hash-size needs a numeric argument"));
            }
        }
        "--max-cache-size" => max_cache_size(next(arg)?)?,
        s if s.starts_with("--max-cache-size=") => max_cache_size(&s["--max-cache-size=".len()..])?,
        "--remap-inputs-file" => {
            let path = next(arg)?;
            bald_args_script_files::read_positioned_remap_file(
                &mut state.common.aux_files,
                state.common.chroot.as_deref(),
                path,
                &mut state.optimization.remap_inputs,
                &mut state.common.aux_hash,
                (position, state.common.mode.lld()),
            )?;
        }
        "-Ttext" | "-Tdata" | "-Tbss" => {
            let addr = parse_section_address(next(arg)?, state.common.mode.lld())?;
            state.elf_layout.set_section_start((format!(".{}", &arg[2..]), addr), true, state.common.mode.lld());
        }
        s if s.starts_with("--no-lto-") => {
            return Err(message(format!(
                "{s} is not implemented: silently discarding an LTO policy can change the program"
            )));
        }
        "--hash-style" => state.elf_layout.hash_style = parse_hash_style(next(arg)?)?,
        "--section-start" => state.elf_layout.set_section_start(
            parse_section_start(next(arg)?, state.common.mode.lld())?,
            false,
            state.common.mode.lld(),
        ),
        "--unresolved-symbols" => state.elf_link.z.unresolved.set_mode(parse_unresolved(next(arg)?)?),
        "--undefined-glob" => state.elf_dynamic.undefined_glob.push(next(arg)?.to_string()),
        s if s.starts_with("--undefined-glob=") => {
            state.elf_dynamic.undefined_glob.push(s["--undefined-glob=".len()..].to_string())
        }
        "--error-limit" => bald_args_values::set_error_limit(next(arg)?, state.diagnostics, diagnostics)?,
        s if s.starts_with("--error-limit=") => {
            bald_args_values::set_error_limit(&s["--error-limit=".len()..], state.diagnostics, diagnostics)?
        }
        "--no-allow-multiple-definition" => state.elf_link.z.multiple_definitions.set_long_option(false),
        "--no-nmagic" => bald_args_values::magic_mode(state.elf_layout, state.common.mode.lld(), false, false),
        "--dependent-libraries" => state.elf_link.dependent_libraries = true,
        "--no-dependent-libraries" => state.elf_link.dependent_libraries = false,
        "--gnu-unique" => state.elf_link.gnu_unique = true,
        "--no-warn-mismatch" => state.elf_link.z.flags.no_warn_mismatch = true,
        "--no-gnu-unique" => state.elf_link.gnu_unique = false,
        "--use-android-relr-tags" => state.optimization.android_relr_tags = true,
        "--no-use-android-relr-tags" => state.optimization.android_relr_tags = false,
        s if state.optimization.memtag.long_option(s, || next(s))? => {}
        "--execute-only" => state.optimization.execute_only = true,
        "--no-execute-only" => state.optimization.execute_only = false,
        "--save-temps" | "-plugin-save-temps" | "--plugin-save-temps" => {
            state.diagnostics.save_temps = true;
            state.elf_link.plugin_opts.push(bald_lto_control::Control::SaveTemps("all").to_string());
        }
        s if state.common.mode.lld() && s.starts_with("--save-temps=") => {
            let stage = &s["--save-temps=".len()..];
            bald_args_values::check_save_temps_stage(stage)?;
            state.diagnostics.save_temps = true;
            state.elf_link.plugin_opts.push(bald_lto_control::Control::SaveTemps(stage).to_string());
        }
        _ => return Ok(false),
    }
    Ok(true)
}
/// GNU ld only checks the size: strtoul must consume all of it.
fn max_cache_size(value: &str) -> Result<()> {
    if bald_args_spelling::numbers::gnu_unsigned(value).is_none() {
        return Err(message(format!("invalid cache memory size: {value}")));
    }
    Ok(())
}
