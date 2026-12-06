use anyhow::Result;
use bald_args_state::ParseState;
use bald_error::implementation::message;

/// Take the PE spellings whose behavior differs from the format-neutral arm.
pub fn option<'a>(state: &mut ParseState<'a>, arg: &str, mut next: impl FnMut() -> Option<&'a str>) -> Result<bool> {
    if state.common.mode.lld() && matches!(arg, "-o" | "--output") {
        let output = next().ok_or_else(|| message(format!("{arg}: missing argument")))?;
        state.common.output = state.input.native_argv.output(output).map_err(message)?;
        state.common.output_explicit = !output.is_empty();
        return Ok(true);
    }
    if arg == "--dll" {
        state.common.pe_dll_option = Some("--dll");
        state.pe.gnu_dll = true;
        if state.common.mode.lld() {
            state.common.mode.set_platform_shared(true);
        }
        return Ok(true);
    }
    if state.common.mode.lld() && (arg == "-e" || arg == "--entry" || arg.starts_with("--entry=")) {
        let entry = arg
            .strip_prefix("--entry=")
            .map(str::to_owned)
            .or_else(|| next().map(str::to_owned))
            .ok_or_else(|| message(format!("{arg}: missing argument")))?;
        state.pe.no_entry = entry.is_empty();
        state.common.entry = entry;
        state.common.entry_explicit = true;
        return Ok(true);
    }
    Ok(false)
}

pub fn finish(state: &mut ParseState<'_>) {
    if state.pe.gnu_dll && !state.common.mode.lld() {
        // GNU PE's --dll sets the DLL bit independently of the link mode.
        // Automatic exports follow the active -shared mode.
        state.pe.gnu_dll_only = !state.common.mode.shared();
        if !state.common.mode.relocatable() {
            state.common.mode.set_platform_shared(true);
        }
    }
    if state.common.mode.lld() && !state.common.output_explicit && state.common.output.as_os_str().is_empty() {
        super::apply(state);
        state.common.output_explicit = true;
    }
    if !state.common.output_explicit {
        state.common.output =
            if state.common.mode.lld() && state.common.mode.shared() { "a.dll" } else { "a.exe" }.into();
    }
    if !state.common.mode.lld() && !state.common.mode.relocatable() && state.pe.force_exe_suffix {
        let extension = state.common.output.extension().and_then(|value| value.to_str());
        if !extension.is_some_and(|value| value.eq_ignore_ascii_case("exe") || value.eq_ignore_ascii_case("dll")) {
            state.common.output.as_mut_os_string().push(".exe");
        }
    }
    if state.common.mode.lld() && state.pe.mingw_numeric_subsystem {
        state.pe.subsystem_version = state.pe.mingw_subsystem_version;
    }
    if state.common.mode.lld() && state.common.strip_debug {
        state.common.strip_all = false;
    }
}

/// SEARCH_DIR from the configured MinGW tooldir follows all user -L options.
pub fn search_paths(state: &mut ParseState<'_>, program: Option<&std::ffi::OsStr>) {
    if state.common.mode.lld() || state.common.information.no_standard_libraries {
        return;
    }
    if let Some(triple) = bald_args_spelling::program::target(program).filter(|triple| triple.contains("mingw32")) {
        state.input.lib_dirs.push(format!("/usr/{triple}/lib").into());
    }
}
