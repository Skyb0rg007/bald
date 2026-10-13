//! lld-link's defaults that follow from the rest of the command line.

use bald_args_common::{IcfArg, InputKind};
use bald_args_state::ParseState;
use std::path::{Path, PathBuf};

/// For an lld-link-style link, before side-output paths are derived from the
/// output's: without `/OUT`, the output is named after the first input, in
/// the working directory (`dir/main.obj` links `main.exe`, or `main.sys`
/// with `/DRIVER`), and a DLL gets an import library beside it unless
/// `/NOIMPLIB` is given.
pub fn apply(state: &mut ParseState<'_>) {
    let extension = if state.common.shared {
        "dll"
    } else if state.pe.driver {
        "sys"
    } else {
        "exe"
    };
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
        let mut name = first.file_stem().unwrap_or_default().to_owned();
        name.push(".");
        name.push(extension);
        state.common.output = name.into();
    }
    if state.common.shared && !state.pe.no_implib && state.pe.out_implib.is_none() {
        state.pe.out_implib = Some(state.common.output.with_extension("lib"));
    }
}

/// `/OPT` choices the command line left open. `/PROFILE` turns REF on and
/// ICF off. lld-link and link.exe otherwise default to REF unless /DEBUG,
/// and to ICF with REF.
pub fn optimization(state: &mut ParseState<'_>, explicit_ref: bool, explicit_icf: bool) {
    if state.pe.profile {
        if !explicit_ref {
            state.elf_layout.gc_sections = true;
        }
        if !explicit_icf {
            state.common.icf = Default::default();
        }
    } else if state.pe.lld_link && !state.elf_link.incremental {
        // lld-link and link.exe: /OPT:REF unless /DEBUG, and /OPT:ICF with
        // REF. Bald's /INCREMENTAL keeps everything for later edits.
        if !explicit_ref {
            state.elf_layout.gc_sections = !state.pe.debug_keep_sections;
        }
        if !explicit_icf && state.elf_layout.gc_sections {
            state.common.icf = IcfArg::All;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn output_and_import_library_follow_lld_link() {
        let mut state = ParseState::default();
        state.input.push_file("dir/first.o.obj");
        state.input.push_file("second.obj");
        state.common.shared = true;
        apply(&mut state);
        assert_eq!(state.common.output, Path::new("first.o.dll"));
        assert_eq!(
            state.pe.out_implib.as_deref(),
            Some(Path::new("first.o.lib"))
        );

        let mut state = ParseState::default();
        state.input.push_file("dir/kernel.obj");
        state.pe.driver = true;
        apply(&mut state);
        assert_eq!(state.common.output, Path::new("kernel.sys"));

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
