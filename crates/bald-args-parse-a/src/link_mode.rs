use super::State;
use bald_args_elf::OutputKind;

/// Apply a canonical output-kind or library-search option after driver spelling resolution.
pub fn apply(state: &mut State<'_, '_>, arg: &str) -> Result<bool, &'static str> {
    let macho = state.macho.ld64_syntax || state.macho.output_option.is_some();
    match arg {
        // GNU ld's -static ahead of every input makes the whole link static:
        // no shared library links, even after a -Bdynamic. After an input
        // it is a positional -Bstatic, which a later -Bdynamic ends.
        "-static" | "--static" => {
            state.elf_layout.static_mode |= state.input.inputs.is_empty();
            state.input.link_static = true;
            state.macho.static_executable = !state.common.mode.relocatable();
            if state.macho.static_executable && (state.macho.ld64_syntax || state.macho.output_option.is_some()) {
                state.common.mode.set_platform_shared(false);
                state.macho.bundle = false;
            }
        }
        // Positional library-search toggles (GNU ld / Solaris ld spellings):
        // they steer the inputs after them between lib<name>.a and
        // lib<name>.so, and refuse a shared library named under -Bstatic.
        "-Bstatic" | "-dn" | "-non_shared" => {
            if !state.common.mode.lld() {
                state.elf_layout.static_mode |= state.input.inputs.is_empty();
            }
            state.input.link_static = true;
        }
        "-Bdynamic" | "-dy" | "-call_shared" => state.input.link_static = false,
        // GNU ELF takes the last of -pie, -no-pie and -shared. LLD rejects
        // -shared -pie and treats -no-pie beside -shared as redundant.
        "-pie" | "--pic-executable" => {
            state.common.mode.select(OutputKind::Pie, macho)?;
        }
        "-no-pie" | "--no-pie" | "-nopie" | "--nopie" => {
            state.common.mode.select(OutputKind::Executable, macho)?;
        }
        "-shared" | "--shared" | "-Bshareable" | "--dll" => {
            if arg == "--dll" {
                state.common.pe_dll_option = Some("--dll");
            }
            state.common.mode.select(OutputKind::Shared, macho)?;
        }
        // GNU -Ur also binds start/stop symbols within this partial output.
        "-r" | "--relocatable" | "-i" | "-Ur" => {
            state.common.mode.select(OutputKind::Relocatable, macho)?;
            if macho {
                state.macho.bundle = false;
            }
            // GNU's -r also switches subsequent library operands to archive search,
            // even if -no-pie later replaces the partial output with an executable.
            if !state.common.mode.lld()
                && !state.macho.ld64_syntax
                && state.macho.output_option.is_none()
                && !state.pe_gnu
            {
                state.input.link_static = true;
            }
            state.macho.static_executable = false;
            state.elf_link.relocatable_constructors |= arg == "-Ur";
        }
        _ => return Ok(false),
    }
    Ok(true)
}
