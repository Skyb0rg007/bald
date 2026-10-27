//! GNU registrations retain raw INPUT names separately from opened paths.
use bald_script_sections::{Command, SecCommand, Sections};
use bald_script_types::Script;
use std::collections::BTreeMap;
use std::collections::BTreeSet;
use std::ops::Range;
use std::path::PathBuf;
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Mode {
    pub as_needed: bool,
    pub copy_needed: bool,
    pub whole_archive: bool,
    pub lazy: bool,
    pub link_static: bool,
    pub binary: bool,
    pub grouped: bool,
    pub rank: u32,
    pub depth: u32,
}
pub struct Entry {
    pub path: PathBuf,
    pub units: Range<usize>,
}
pub struct Plan {
    pub rank_bias: u32,
    pub explicit: bool,
    pub inputs: Vec<Entry>,
    pub literals: Vec<PathBuf>,
    pub mode: Mode,
    pub at: usize,
    pub opened: Option<PathBuf>,
}
pub struct Pending {
    pub explicit: bool,
    pub path: PathBuf,
    pub registration: PathBuf,
    pub mode: Mode,
    pub at: usize,
}
impl Mode {
    pub fn final_flags(flags: bald_args_common::NamedFilePosition, rank: u32, depth: u32) -> Self {
        Self {
            as_needed: flags.as_needed,
            copy_needed: false,
            whole_archive: flags.whole_archive,
            lazy: flags.lazy,
            link_static: flags.link_static,
            binary: flags.binary,
            grouped: false,
            rank,
            depth,
        }
    }
    pub fn input(input: &bald_args_common::Input<'_>, rank: u32) -> Self {
        Self {
            as_needed: input.as_needed,
            copy_needed: input.copy_needed,
            whole_archive: input.whole_archive,
            lazy: input.lazy,
            link_static: input.link_static,
            binary: input.binary,
            grouped: input.group != 0,
            rank,
            depth: 0,
        }
    }
}

pub type Bindings = BTreeMap<Vec<u8>, Arc<[(usize, usize)]>>;
/// Empty producer sets are meaningful: applicability depends on key presence.
pub fn applies_to(sections: &Sections, sources: &Bindings) -> bool {
    sections.file_sensitive()
        && sections
            .commands()
            .iter()
            .flat_map(Command::input_specs)
            .any(|spec| {
                spec.file
                    .named_file_bytes()
                    .is_some_and(|name| sources.contains_key(name))
            })
}

pub fn bind_sections(sections: &mut Sections, sources: &Bindings) {
    if sources.is_empty() {
        return;
    }
    sections.edit_commands(|commands| {
        for command in commands {
            let mut bind = |spec: &mut bald_script_sections::InputSpec| {
                if let Some(ids) = spec
                    .file
                    .named_file_bytes()
                    .and_then(|name| sources.get(name))
                {
                    spec.file.bind_registration(ids.clone());
                }
            };
            match command {
                Command::Discard(specs) => specs.iter_mut().for_each(&mut bind),
                Command::Output(output) => output.body.iter_mut().for_each(|item| {
                    if let SecCommand::Input(spec) = item {
                        bind(spec);
                    }
                }),
                Command::Assign(_) | Command::Assert(..) => {}
            }
        }
    });
}
/// Registration occurs before opening any selector-supplied files. Resolving
/// only after every parsed script is known lets later INPUT share a literal.
pub fn literals(script: &Script) -> anyhow::Result<Vec<PathBuf>> {
    let mut seen = BTreeSet::new();
    script
        .sections
        .as_ref()
        .into_iter()
        .flat_map(|sections| sections.named_files_bytes())
        .filter(|name| seen.insert(*name))
        .map(|name| bald_script_text::native_path(name).map_err(anyhow::Error::msg))
        .collect()
}
