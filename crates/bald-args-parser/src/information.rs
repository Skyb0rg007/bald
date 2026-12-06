use anyhow::Result;
use bald_args_elf::OptimizationArgs;
use bald_args_state::ParseState;
use bald_input_format::{Detection, InputFormat};
use std::ffi::OsStr;

/// The native CLI follows its inputs. Compatible driver names retain their
/// configured-target report, including information requests without inputs.
#[cold]
pub fn infer_output_format(state: &mut ParseState<'_>, frontend: Option<InputFormat>) -> Result<String> {
    let remap = OptimizationArgs::remap_rules(&state.optimization.remap_inputs);
    let (detection, elf_arch, coff_machine) = bald_input_format::probe_output_target(
        state.common.chroot.as_deref(),
        &state.input.inputs,
        &state.pe.definitions,
        remap.as_deref(),
        state.common.mode.lld(),
    );
    let target = frontend.or(if state.macho.ld64_syntax || state.macho.arch.is_some() {
        Some(InputFormat::Macho)
    } else if state.pe.lld_link || state.pe.machine.is_some() {
        Some(InputFormat::Coff)
    } else {
        None
    });
    let format = match detection {
        Detection::Recognized(format) => {
            if let Some(target) = target {
                anyhow::ensure!(target == format, "this link targets {target:?} but its input is {format:?}");
            }
            format
        }
        Detection::Unreadable(error) => {
            let (path, error) = error.into_parts();
            return Err(anyhow::Error::new(error).context(format!("cannot read input {}", path.display())));
        }
        Detection::Unknown { .. } | Detection::AmbiguousBitcode { .. } => target.unwrap_or(InputFormat::Elf),
    };
    let name = match format {
        InputFormat::Elf => {
            state.finish_output_format()?;
            if let Some(raw) = state.optimization.oformat {
                return Ok(format!("{}\n", raw.name()));
            }
            let script = state.script.script_targets.iter().find_map(|name| bald_script_targets::format_arch(name));
            let arch = state.optimization.emulation.or(script).or(elf_arch).ok_or_else(|| {
                anyhow::anyhow!("--print-output-format cannot determine the ELF architecture; pass -m EMULATION")
            })?;
            bald_script_targets::canonical_format(arch)
        }
        InputFormat::Coff => {
            anyhow::ensure!(state.optimization.emulation.is_none(), "an ELF -m emulation requires ELF inputs");
            anyhow::ensure!(!state.optimization.oformat_explicit, "--oformat requires ELF inputs");
            let machine = state.pe.machine.or(coff_machine).ok_or_else(|| {
                anyhow::anyhow!("--print-output-format cannot determine the PE/COFF machine; pass /machine:NAME")
            })?;
            bald_driver_options::info::pe_output_format(machine, state.common.mode.relocatable())
        }
        InputFormat::Macho | InputFormat::Wasm => {
            anyhow::bail!("--print-output-format is only available for ELF and PE/COFF targets");
        }
    };
    Ok(format!("{name}\n"))
}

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
            state.common.mode.relocatable(),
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
        && !state.common.mode.lld()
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
                    if state.common.mode.shared() || state.common.mode.pie() { 0 } else { arch.default_image_base() }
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
