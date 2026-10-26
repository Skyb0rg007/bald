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
#[derive(Default)]
pub struct ImplicitScript {
    pub output: Option<std::path::PathBuf>,
    pub output_format: Option<(bool, bald_script_types::OutputFormat)>,
    pub startup: Option<std::path::PathBuf>,
    pub version: Vec<Vec<u8>>,
    pub implicit_version: Option<Box<bald_version_script_lex::ImplicitVersion>>,
    pub no_cross_refs: Vec<bald_script_types::NoCrossRefs>,
    pub force_common: bool,
    pub inhibit_common: bool,
    pub force_group_allocation: bool,
    pub path: String,
    /// `ENTRY(symbol)`: the entry point, unless `-e` named one.
    pub entry: Option<bald_script_name::Name>,
    /// `EXTERN(symbol ...)`: undefined references, as `-u` makes.
    pub externs: Vec<bald_script_name::Name>,
    /// Assignments outside SECTIONS (`PROVIDE` and `HIDDEN` too), which
    /// join the link's top-level script assignments as `--defsym`'s do.
    pub assignments: Vec<Assign>,
    /// A SECTIONS command that describes output sections: GNU ld warns
    /// that `-T` was probably meant, and lld applies it as `-T` would.
    pub sections: Option<Sections>,
}

impl ImplicitScript {
    pub fn has_directives(&self) -> bool {
        self.output_format.is_some()
            || self.entry.is_some()
            || !self.externs.is_empty()
            || !self.assignments.is_empty()
            || self.sections.is_some()
            || self.output.is_some()
            || self.startup.is_some()
            || !self.version.is_empty()
            || !self.no_cross_refs.is_empty()
            || self.force_common
            || self.inhibit_common
            || self.force_group_allocation
    }
}

/// Parse text that may be a linker script. Returns None for data that
/// cannot be one. A script that asks nothing of the link (empty, comments
/// only, or only `TARGET(...)`) is still one, as GNU ld and lld accept it.
/// Syntax errors stay errors so their precise diagnostics are not replaced
/// by a generic "unrecognized file type".
/// `load` reads the files its `INCLUDE`s name.
pub fn parse(data: &[u8], load: Option<&IncludeLoader<'_>>) -> Result<Option<Script>> {
    parse_for(data, load, false)
}

pub fn parse_for(
    data: &[u8],
    load: Option<&IncludeLoader<'_>>,
    lld: bool,
) -> Result<Option<Script>> {
    parse_with_pages(data, load, lld, (None, None))
}

pub fn parse_with_pages(
    data: &[u8],
    load: Option<&IncludeLoader<'_>>,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
) -> Result<Option<Script>> {
    // File size does not distinguish a script from binary data: generated
    // command lists and comments can legitimately exceed a megabyte.
    if data.contains(&0) || data.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let mut script =
        bald_script::parse_linking_bytes_with_pages(data, load, false, lld, pages, 0x1000)
            .map_err(bald_error::Error::into_anyhow)?;
    if !lld && script.has_invalid_characters {
        return Ok(None);
    }
    if !lld && !script.version.is_empty() {
        let text = script.version.join(&b'\n');
        let Ok(tokens) = bald_version_script_lex::tokenize_gnu_implicit(&text) else {
            return Ok(None);
        };
        script.implicit_version = Some(Box::new(bald_version_script_lex::ImplicitVersion {
            text,
            tokens,
        }));
    }
    if script.invalid_input_target {
        anyhow::bail!("INPUT uses an unsupported TARGET");
    }
    if !lld && script.invalid_filename_token {
        return Ok(None);
    }
    // A script can expose large inputs outside the initial file-size estimate.
    bald_memory_advice::process_heap::advise();
    Ok(Some(script))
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
        output: script.output.take(),
        output_format: script
            .output_formats
            .first()
            .map(|event| (false, event.format.clone())),
        startup: script.startup.take(),
        version: std::mem::take(&mut script.version),
        implicit_version: script.implicit_version.take(),
        no_cross_refs: std::mem::take(&mut script.no_cross_refs),
        force_common: script.force_common,
        inhibit_common: script.inhibit_common,
        force_group_allocation: script.force_group_allocation,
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
            .map(|entry| (entry.path.to_str().unwrap(), entry.as_needed))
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
        assert_eq!(found.entry.as_deref(), Some(b"go".as_slice()));
        assert_eq!(found.externs, ["a", "b"]);
        let names: Vec<_> = (found.assignments.iter())
            .map(|a| (a.name.as_bytes(), a.provide))
            .collect();
        assert_eq!(names, [(b"p".as_slice(), true), (b"q".as_slice(), false)]);
        assert!(parse(b"OUTPUT_ARCH(i386:x86-64)", None).unwrap().is_some());
        let mut layout = parse(b"SECTIONS { .text : { *(.text) } }", None)
            .unwrap()
            .unwrap();
        let found = directives("l.ld", &mut layout).unwrap();
        assert!(found.sections.is_some() && found.assignments.is_empty());
    }

    #[test]
    fn scripts_asking_nothing_are_still_scripts() {
        for text in [
            &b""[..],
            b"/* nothing */\n",
            b"  \n",
            b"TARGET(elf64-x86-64)",
        ] {
            let script = parse(text, None).unwrap().expect("a linker script");
            assert!(script.inputs.is_empty() && script.sections.is_none());
        }
        let garbage = [
            &b"\x00\x00\x00\x00"[..],
            b"\x7fELF\x02\x01\xff\xfe",
            b"a\x00b",
        ];
        for data in garbage {
            assert!(parse(data, None).unwrap().is_none());
        }
    }
}

/// Replay already parsed target metadata without reopening an explicit script.
pub fn push_format_events<I: Iterator<Item = bald_script_types::OutputFormatEvent>>(
    events: &mut std::iter::Peekable<I>,
    before_input: usize,
    explicit: bool,
    scripts: &mut Vec<ImplicitScript>,
) {
    while events
        .peek()
        .is_some_and(|event| event.before_input == before_input)
    {
        let event = events.next().unwrap();
        scripts.push(ImplicitScript {
            output_format: Some((explicit, event.format)),
            ..Default::default()
        });
    }
}

/// The next output or format directive among a script's INPUT/GROUP entries.
pub fn next_directive<I: Iterator<Item = bald_script_types::OutputFormatEvent>>(
    events: &mut std::iter::Peekable<I>,
    output: bool,
    output_after: usize,
) -> usize {
    events
        .peek()
        .map_or(usize::MAX, |event| event.before_input)
        .min(if output { output_after } else { usize::MAX })
}

#[cfg(test)]
mod filename_lexical_tests {
    use super::parse_for;
    #[test]
    fn gnu_implicit_selector_noise_is_not_a_script_but_quoted_bytes_are() {
        let unquoted = b"SECTIONS { .x : { *(EXCLUDE_FILE(a\xff.o) .pick) } }";
        assert!(parse_for(unquoted, None, false).unwrap().is_none());
        assert!(parse_for(unquoted, None, true).unwrap().is_some());
        let quoted = b"SECTIONS { .x : { *(EXCLUDE_FILE(\"a\xff.o\") .pick) } }";
        assert!(parse_for(quoted, None, false).unwrap().is_some());
        let warning = b"SECTIONS { .x : { INPUT_SECTION_FLAGS(UNKNOWN) *(.pick) } }";
        assert!(parse_for(warning, None, false).unwrap().is_some());
    }
}
