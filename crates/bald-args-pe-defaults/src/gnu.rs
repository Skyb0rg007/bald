//! Late and positional policies belonging to GNU-style PE command lines.
use anyhow::Result;
use bald_args_state::ParseState;
use bald_error::implementation::{literal, message};

/// Take the PE spellings whose behavior differs from the format-neutral arm.
pub fn option<'a>(
    state: &mut ParseState<'a>,
    arg: &str,
    mut next: impl FnMut() -> Option<&'a str>,
) -> Result<bool> {
    if state.common.lld && matches!(arg, "-o" | "--output") {
        let output = next().ok_or_else(|| message(format!("{arg}: missing argument")))?;
        state.common.output = output.into();
        state.common.output_explicit = !output.is_empty();
        return Ok(true);
    }
    if state.common.lld && arg == "--output=" {
        state.common.output = "".into();
        state.common.output_explicit = false;
        return Ok(true);
    }
    if arg == "--dll" {
        if !state.common.lld && state.common.relocatable {
            return Err(literal("-r and --dll may not be used together"));
        }
        state.common.shared = true;
        state.pe.gnu_dll = true;
        state.pe.gnu_dll_only = !state.common.lld;
        if !state.common.lld {
            state.elf_layout.pie = false;
        }
        return Ok(true);
    }
    if state.common.lld && (arg == "-e" || arg == "--entry" || arg.starts_with("--entry=")) {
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
    if state.common.lld
        && !state.common.output_explicit
        && state.common.output.as_os_str().is_empty()
    {
        super::apply(state);
        state.common.output_explicit = true;
    }
    if !state.common.output_explicit {
        state.common.output = if state.common.lld && state.common.shared {
            "a.dll"
        } else {
            "a.exe"
        }
        .into();
    }
    if !state.common.lld && !state.common.relocatable && state.pe.force_exe_suffix {
        let extension = state
            .common
            .output
            .extension()
            .and_then(|value| value.to_str());
        if !extension.is_some_and(|value| {
            value.eq_ignore_ascii_case("exe") || value.eq_ignore_ascii_case("dll")
        }) {
            state.common.output.as_mut_os_string().push(".exe");
        }
    }
    state.pe.gnu_dll_only &= !state.common.shared_seen;
    if state.common.lld && state.pe.mingw_numeric_subsystem {
        state.pe.subsystem_version = state.pe.mingw_subsystem_version;
    }
    if state.common.lld && state.common.strip_debug {
        state.common.strip_all = false;
    }
}

/// SEARCH_DIR from the configured MinGW tooldir follows all user -L options.
pub fn search_paths(state: &mut ParseState<'_>, program: Option<&std::ffi::OsStr>) {
    if state.common.lld || state.common.information.no_standard_libraries {
        return;
    }
    if let Some(triple) =
        bald_args_spelling::program::target(program).filter(|triple| triple.contains("mingw32"))
    {
        state
            .input
            .lib_dirs
            .push(format!("/usr/{triple}/lib").into());
    }
}
