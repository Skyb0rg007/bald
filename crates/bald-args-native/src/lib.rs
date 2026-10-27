//! Typed native path arguments, interpreted only after process handoff.
use bald_args_state::ParseState;
use bald_native_argv::PathOption;

pub fn handle(state: &mut ParseState<'_>, arg: &str) -> anyhow::Result<bool> {
    if state.input.push_transported_file(arg)? {
        return Ok(true);
    }
    let Some((kind, value)) = state
        .input
        .native_argv
        .path_option(arg)
        .map_err(anyhow::Error::msg)?
    else {
        return Ok(false);
    };
    match kind {
        PathOption::Rpath => state.common.rpath.push(value),
        PathOption::OsoPrefix => state.macho.oso_prefix = Some(value),
        PathOption::RpathLink => state.elf_dynamic.rpath_link.push(value),
        PathOption::DefaultLibrary => state.pe.directives.push(format!("/defaultlib:{value}")),
    }
    Ok(true)
}
