//! lld-link's defaults that follow from the rest of the command line.

use bald_args_common::InputKind;
use bald_args_state::ParseState;
use std::path::{Path, PathBuf};

/// For an lld-link-style link, before side-output paths are derived from the
/// output's: without `/OUT`, the output is named after the first input
/// (`main.obj` links `main.exe`), and a DLL gets an import library beside it
/// unless `/NOIMPLIB` is given.
pub fn apply(state: &mut ParseState<'_>) {
    let extension = if state.common.shared { "dll" } else { "exe" };
    if state.common.output == Path::new("a.out")
        && let Some(first) = state
            .input
            .inputs
            .iter()
            .find_map(|input| match &input.kind {
                InputKind::File(path) => Some(PathBuf::from(path.as_ref())),
                _ => None,
            })
    {
        state.common.output = first.with_extension(extension);
    }
    if state.common.shared && !state.pe.no_implib && state.pe.out_implib.is_none() {
        state.pe.out_implib = Some(state.common.output.with_extension("lib"));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_and_import_library_follow_lld_link() {
        let mut state = ParseState::default();
        state.input.push_file("dir/first.obj");
        state.input.push_file("second.obj");
        state.common.shared = true;
        apply(&mut state);
        assert_eq!(state.common.output, Path::new("dir/first.dll"));
        assert_eq!(
            state.pe.out_implib.as_deref(),
            Some(Path::new("dir/first.lib"))
        );

        let mut state = ParseState::default();
        state.input.push_file("main.obj");
        state.common.output = PathBuf::from("named.exe");
        apply(&mut state);
        assert_eq!(state.common.output, Path::new("named.exe"));
        assert_eq!(
            state.pe.out_implib, None,
            "an EXE gets no import library by default"
        );

        let mut state = ParseState::default();
        state.input.push_file("lib.obj");
        state.common.shared = true;
        state.pe.no_implib = true;
        apply(&mut state);
        assert_eq!(state.pe.out_implib, None);
    }
}
