//! A linker script read as an input file rather than through `-T`: an
//! "implicit" script. GNU ld adds what one says to the link: its INPUT and
//! GROUP files, an ENTRY, EXTERN references, SEARCH_DIR paths for the
//! libraries it names, and assignments outside SECTIONS. Input expansion
//! reads the file list itself; the rest travels back to the driver in an
//! [`ImplicitScript`], since it changes options that were settled before
//! any input was opened.

use anyhow::Result;
use bald_script_expr::Assign;
use bald_script_sections::Sections;
use bald_script_types::{IncludeLoader, Script};

/// What an implicit script asks of the link besides its files.
pub struct ImplicitScript {
    pub path: String,
    /// `ENTRY(symbol)`: the entry point, unless `-e` named one.
    pub entry: Option<String>,
    /// `EXTERN(symbol ...)`: undefined references, as `-u` makes.
    pub externs: Vec<String>,
    /// Assignments outside SECTIONS (`PROVIDE` and `HIDDEN` too), which
    /// join the link's top-level script assignments as `--defsym`'s do.
    pub assignments: Vec<Assign>,
    /// A SECTIONS command that describes output sections: GNU ld warns
    /// that `-T` was probably meant, and lld applies it as `-T` would.
    pub sections: Option<Sections>,
}

/// Parse text that may be a linker script. Returns None for data that
/// cannot be one, or for a script that asks nothing of the link: such a
/// file is no input of any kind. Syntax errors stay errors so their precise
/// diagnostics are not replaced by a generic "unrecognized file type".
/// `load` reads the files its `INCLUDE`s name.
pub fn parse(data: &[u8], load: Option<&IncludeLoader<'_>>) -> Result<Option<Script>> {
    // Scripts are text and small; the bound keeps a stray binary out of the
    // parser rather than describing any real script.
    if data.len() > (1 << 20) || !data.is_ascii() {
        return Ok(None);
    }
    let text = std::str::from_utf8(data).expect("ASCII input is valid UTF-8");
    let script = bald_script::parse_with(text, load).map_err(bald_error::Error::into_anyhow)?;
    let empty = script.inputs.is_empty()
        && script.sections.is_none()
        && script.entry.is_none()
        && script.externs.is_empty()
        && script.search_dirs.is_empty()
        && script.target_constraints.is_empty();
    Ok((!empty).then_some(script))
}

/// What `script` asks of the link besides its files. OUTPUT_FORMAT and
/// OUTPUT_ARCH are accepted and ignored: the objects decide the output's
/// architecture. A SECTIONS command that describes output sections travels
/// whole, to become the layout as a `-T` script's would. (A `-T` script
/// that only lists files is expanded here too, after its other commands
/// were applied with the options.)
pub fn directives(path: &str, script: &mut Script) -> Result<ImplicitScript> {
    let assignments = (script.sections.as_ref()).map(|sections| {
        sections
            .only_assignments()
            .map(|a| a.into_iter().cloned().collect())
    });
    let (assignments, sections) = match assignments {
        None => (Vec::new(), None),
        Some(Some(assignments)) => (assignments, None),
        Some(None) => (Vec::new(), script.sections.take()),
    };
    Ok(ImplicitScript {
        path: path.to_string(),
        entry: script.entry.take(),
        externs: std::mem::take(&mut script.externs),
        assignments,
        sections,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn input_script_preserves_as_needed_scope() {
        let script = parse(
            b"OUTPUT_FORMAT(\"elf64-x86-64\") GROUP(\"a path.o\" AS_NEEDED(libx.so liby.so) elf-helper.o)",
            None,
        )
        .unwrap()
        .unwrap();
        let got: Vec<_> = script
            .inputs
            .iter()
            .map(|entry| (entry.path.as_str(), entry.as_needed))
            .collect();
        assert_eq!(
            got,
            [
                ("a path.o", false),
                ("libx.so", true),
                ("liby.so", true),
                ("elf-helper.o", false),
            ]
        );
    }

    #[test]
    fn input_script_preserves_syntax_errors() {
        for malformed in [&b"GROUP(a.o AS_NEEDED(libx.so)"[..], &b"GROUP a.o"[..]] {
            let error = parse(malformed, None).unwrap_err().to_string();
            assert!(
                error.contains("expected"),
                "parser diagnostic was lost: {error}"
            );
        }
    }

    #[test]
    fn directives_without_files_make_a_script() {
        let mut script = parse(b"ENTRY(go) EXTERN(a b) PROVIDE(p = 1); q = a + 1;", None)
            .unwrap()
            .unwrap();
        let found = directives("s.ld", &mut script).unwrap();
        assert_eq!(found.entry.as_deref(), Some("go"));
        assert_eq!(found.externs, ["a", "b"]);
        let names: Vec<_> = (found.assignments.iter())
            .map(|a| (a.name.as_str(), a.provide))
            .collect();
        assert_eq!(names, [("p", true), ("q", false)]);
        assert!(parse(b"OUTPUT_ARCH(i386:x86-64)", None).unwrap().is_some());
        assert!(parse(b"/* nothing */", None).unwrap().is_none());
        let mut layout = parse(b"SECTIONS { .text : { *(.text) } }", None)
            .unwrap()
            .unwrap();
        let found = directives("l.ld", &mut layout).unwrap();
        assert!(found.sections.is_some() && found.assignments.is_empty());
    }
}
