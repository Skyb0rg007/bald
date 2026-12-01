use anyhow::Result;
use bald_args_state::ParseState;
use std::ffi::OsStr;

#[cold]
pub fn finish(state: &mut ParseState<'_>, pe_gnu: bool, program: Option<&OsStr>) -> Result<Option<String>> {
    if !state.common.information.print_output_format && !state.elf_link.verbose {
        return Ok(None);
    }
    let arch = state.optimization.emulation.unwrap_or_else(bald_args_gnu_defaults::host);
    let explicit = state.common.information.output_format.as_deref();
    if state.common.information.print_output_format {
        let selected = bald_driver_options::info::output_format(
            program,
            pe_gnu || state.pe.lld_link,
            state.macho.ld64_syntax,
            state.pe.machine,
            state.common.relocatable,
            explicit,
        )
        .map_err(anyhow::Error::msg)?;
        return Ok(Some(format!(
            "{}\n",
            selected.or(explicit).unwrap_or_else(|| bald_script_targets::canonical_format(arch))
        )));
    }
    let format = explicit.unwrap_or_else(|| bald_script_targets::canonical_format(arch));
    if state.elf_link.verbose
        && !state.common.lld
        && !pe_gnu
        && !state.pe.lld_link
        && !state.macho.ld64_syntax
        && !matches!(bald_args_spelling::program::name(program), Some("bald-macho" | "bald-pe"))
    {
        let dirs = if state.common.information.no_standard_libraries {
            Vec::new()
        } else {
            bald_args_gnu_defaults::search_dirs(arch)
        };
        if state.elf_link.verbose {
            let text = bald_args_gnu_defaults::verbose_with_bind_now(
                format,
                arch,
                state.common.image_base.unwrap_or_else(|| {
                    if state.common.shared || state.elf_layout.pie { 0 } else { arch.default_image_base() }
                }),
                &dirs,
                state.elf_link.z.now,
            );
            if state.input.inputs.is_empty() {
                return Ok(Some(text));
            }
            anyhow::ensure!(
                !bald_special_output::names_stdout(&state.common.output),
                "cannot write both the linked image and text reports to standard output"
            );
            use std::io::Write as _;
            let _ = std::io::stdout().write_all(text.as_bytes());
        }
    }
    Ok(None)
}
