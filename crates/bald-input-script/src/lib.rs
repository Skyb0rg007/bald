//! A linker script read as an input file rather than through `-T`: an
//! "implicit" script. GNU ld adds what one says to the link: its INPUT and
//! GROUP files, an ENTRY, EXTERN references, SEARCH_DIR paths for the
//! libraries it names, and assignments outside SECTIONS. Input expansion
//! reads the file list itself; the rest travels back to the driver in an
//! [`ImplicitScript`], since it changes options that were settled before
//! any input was opened.

use anyhow::Result;
use bald_script_expr::Assign;
use bald_script_sections::{Command, Sections};
use bald_script_types::{IncludeLoader, Script};

pub mod cli;
pub mod opening;
pub mod provide;
pub mod registration;

/// What an implicit script asks of the link besides its files.
#[derive(Default)]
pub struct ImplicitScript {
    /// Original top-level input index, shared by scripts nested through INPUT.
    pub position: usize,
    /// Expanded raw-unit boundary at script opening, relative until flattened.
    pub load_position: usize,
    pub opening_phase: ProvidePhase,
    pub group_end: Option<usize>,
    pub provide_positions: Vec<(bald_script_expr::AssignId, usize)>,
    pub input_command_ends: Vec<usize>,
    /// A lexical command slice around recursively opened INPUT entries.
    pub command_fragment: Option<(usize, Vec<Command>)>,
    pub applied_fragment: bool,
    pub registration: Option<Box<registration::Plan>>,
    pub bindings: Option<registration::Bindings>,
    pub output: Option<std::path::PathBuf>,
    pub target_constraints: Vec<String>,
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
            || self.bindings.is_some()
            || !self.target_constraints.is_empty()
            || self.has_other_directives()
    }

    /// Effects beyond format replay and invocation-local literal bindings.
    pub fn has_other_directives(&self) -> bool {
        self.entry.is_some()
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
            || self.command_fragment.is_some()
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
    parse_with_memory(data, load, lld, pages, None)
}

pub fn parse_with_memory(
    data: &[u8],
    load: Option<&IncludeLoader<'_>>,
    lld: bool,
    pages: (Option<u64>, Option<u64>),
    memory: Option<&bald_script_types::memory::Memory>,
) -> Result<Option<Script>> {
    if data.contains(&0) || data.starts_with(b"\x7fELF") {
        return Ok(None);
    }
    let mut script = bald_script_parse::parse_linking_bytes_with_memory(
        data, load, false, lld, pages, 0x1000, memory,
    )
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
        position: 0,
        load_position: 0,
        opening_phase: ProvidePhase::BeforeDefault,
        group_end: None,
        provide_positions: Vec::new(),
        input_command_ends: std::mem::take(&mut script.input_command_ends),
        command_fragment: None,
        applied_fragment: false,
        registration: None,
        bindings: None,
        output: script.output.take(),
        target_constraints: std::mem::take(&mut script.target_constraints),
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

#[derive(Clone, Default)]
pub struct CliScriptOrder {
    pub events: Vec<(usize, CliScriptEvent)>,
    pub memory: Vec<(usize, bald_script_types::memory::Memory)>,
    pub original_sections: Option<Sections>,
    pub gnu_provides: Vec<PositionalProvide>,
    pub gnu_defaults: Vec<PositionalDefault>,
}

#[derive(Clone)]
pub enum CliScriptEvent {
    Defsym(String),
    Absolute(usize),
    Frozen(Box<Assign>),
    /// End of the commands accumulated by an explicit script.
    Script(usize),
    /// Commands replayed around INPUTs when the explicit script stays one input.
    DeferredScript(usize),
}

/// Lexical command slices around nested INPUT files, independent of unit scan
/// ranks. Original directives remain intact for callers that need no CLI merge.
pub struct CommandOrder {
    commands: Vec<Command>,
    ends: Vec<usize>,
    path: String,
    position: usize,
    applied: bool,
    fragments: bool,
}

impl CommandOrder {
    pub fn new(scripts: &mut [ImplicitScript]) -> Option<Self> {
        Self::for_mode(scripts, true)
    }
    pub fn for_mode(scripts: &mut [ImplicitScript], fragments: bool) -> Option<Self> {
        let first = scripts.first_mut()?;
        if first.input_command_ends.is_empty()
            || (!fragments && !first.assignments.iter().any(|a| a.provide))
        {
            return None;
        }
        let commands = first
            .command_fragment
            .as_ref()
            .map(|(_, commands)| commands.clone())
            .unwrap_or_else(|| {
                first.sections.as_ref().map_or_else(
                    || {
                        first
                            .assignments
                            .iter()
                            .cloned()
                            .map(Command::Assign)
                            .collect()
                    },
                    |s| s.commands().to_vec(),
                )
            });
        if commands.is_empty() {
            return None;
        }
        let order = Self {
            commands,
            ends: std::mem::take(&mut first.input_command_ends),
            path: first.path.clone(),
            position: first.position,
            applied: first.applied_fragment,
            fragments,
        };
        if fragments {
            first.command_fragment = Some((0, order.commands[..order.ends[0]].to_vec()));
        }
        Some(order)
    }

    pub fn push_after(order: &Option<Self>, input: usize, scripts: &mut Vec<ImplicitScript>) {
        let Some(order) = order.as_ref().filter(|order| order.fragments) else {
            return;
        };
        let start = order.ends[input];
        let end = order
            .ends
            .get(input + 1)
            .copied()
            .unwrap_or(order.commands.len());
        if start < end {
            scripts.push(ImplicitScript {
                path: order.path.clone(),
                position: order.position,
                applied_fragment: order.applied,
                command_fragment: Some((start, order.commands[start..end].to_vec())),
                ..Default::default()
            });
        }
    }
    pub fn load_after(
        order: &Option<Self>,
        input: usize,
        units: usize,
        scripts: &mut [ImplicitScript],
    ) {
        let Some(order) = order.as_ref().filter(|order| !order.fragments) else {
            return;
        };
        let start = order.ends[input];
        let end = order
            .ends
            .get(input + 1)
            .copied()
            .unwrap_or(order.commands.len());
        for command in &order.commands[start..end] {
            if let Command::Assign(assign) = command
                && assign.provide
            {
                scripts[0].provide_positions.push((assign.id, units));
            }
        }
    }
}

pub fn record_explicit(
    slot: &mut Option<Box<CliScriptOrder>>,
    position: usize,
    sections: Option<&Sections>,
    boundaries: &[usize],
    deferred: bool,
    memory_seed: Option<&bald_script_types::memory::Memory>,
) {
    let order = slot.get_or_insert_default();
    if let Some(mut memory) = bald_script_types::memory::Memory::capture(sections) {
        if let Some(seed) = memory_seed {
            memory.inherited_regions = seed.regions.iter().map(|r| r.name.clone()).collect();
            memory.inherited_aliases = seed.aliases.iter().map(|(a, _)| a.clone()).collect();
        }
        order.memory.push((position, memory));
    }
    let start = order
        .events
        .iter()
        .rev()
        .find_map(|(_, event)| match event {
            CliScriptEvent::Script(end) | CliScriptEvent::DeferredScript(end) => Some(*end),
            CliScriptEvent::Defsym(_) | CliScriptEvent::Absolute(_) | CliScriptEvent::Frozen(_) => {
                None
            }
        })
        .unwrap_or(0);
    if deferred && !boundaries.is_empty() {
        let end = sections.map_or(start, |s| s.commands().len());
        order
            .events
            .push((position, CliScriptEvent::DeferredScript(end)));
        return;
    }
    for (input, &end) in boundaries.iter().enumerate() {
        order
            .events
            .push((position + input, CliScriptEvent::Script(start + end)));
    }
    let end = sections.map_or(start, |s| s.commands().len());
    order
        .events
        .push((position + boundaries.len(), CliScriptEvent::Script(end)));
}

#[cfg(test)]
mod order_tests {
    #[test]
    fn ordinary_group_scripts_keep_the_no_directives_fast_path() {
        let mut parsed = super::parse_for(b"GROUP(libx.so liby.so)", None, true)
            .unwrap()
            .unwrap();
        let mut scripts = vec![super::directives("libc.so", &mut parsed).unwrap()];
        assert!(super::CommandOrder::new(&mut scripts).is_none());
        assert!(!scripts[0].has_directives());
    }
}

/// Ordering-only fragments of an explicit script replayed as one input for its
/// OUTPUT directives. Its real layout and options were already applied.
pub fn applied_order(path: &str, script: &Script, position: usize) -> Vec<ImplicitScript> {
    let Some(sections) = script
        .sections
        .as_ref()
        .filter(|_| !script.input_command_ends.is_empty())
    else {
        return Vec::new();
    };
    if sections.commands().is_empty() {
        return Vec::new();
    }
    vec![ImplicitScript {
        position,
        path: path.to_string(),
        input_command_ends: script.input_command_ends.clone(),
        command_fragment: Some((0, sections.commands().to_vec())),
        applied_fragment: true,
        ..Default::default()
    }]
}

/// Build cold script directives and their nested command history together.
pub fn ordered_directives(
    path: &str,
    script: &mut Script,
    applied: bool,
    lld: bool,
    position: usize,
) -> Result<(Vec<ImplicitScript>, Option<CommandOrder>)> {
    let mut scripts = if applied {
        if lld {
            applied_order(path, script, position)
        } else {
            Vec::new()
        }
    } else {
        vec![directives(path, script)?]
    };
    for script in &mut scripts {
        script.position = position;
    }
    let order = CommandOrder::for_mode(&mut scripts, lld);
    Ok((scripts, order))
}

/// OUTPUT is replayed after the INPUT entries that preceded it.
pub fn push_output_directive(
    scripts: &mut Vec<ImplicitScript>,
    output: &mut Option<std::path::PathBuf>,
) {
    if let Some(output) = output.take() {
        scripts.push(ImplicitScript {
            output: Some(output),
            ..Default::default()
        });
    }
}

/// A positional GNU PROVIDE at its final assignment identity and opening point.
#[derive(Clone)]
pub struct PositionalProvide {
    pub name: Vec<u8>,
    pub position: usize,
    pub assignment: bald_script_expr::AssignId,
    pub phase: ProvidePhase,
}

#[derive(Clone)]
pub struct PositionalDefault {
    pub name: Vec<u8>,
    pub command: usize,
    pub phase: ProvidePhase,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ProvidePhase {
    #[default]
    BeforeDefault,
    AfterDefault,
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
