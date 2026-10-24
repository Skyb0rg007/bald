//! Per-pattern sorting policy for a script input description.
use bald_input_origin::Source;
use bald_script_sections::{Command, InputSpec, SecCommand, Sections, SortKind};

pub fn specs(sections: &Sections) -> Vec<Option<&InputSpec>> {
    let mut specs = vec![None; sections.spec_count()];
    for command in &sections.commands {
        match command {
            Command::Output(output) => {
                for item in &output.body {
                    if let SecCommand::Input(spec) = item {
                        specs[spec.rank.index()] = Some(spec);
                    }
                }
            }
            Command::Discard(inputs) => {
                for spec in inputs {
                    specs[spec.rank.index()] = Some(spec);
                }
            }
            _ => {}
        }
    }
    specs
}

pub fn mixed(spec: &InputSpec) -> bool {
    spec.pattern_sorts
        .iter()
        .any(|&(kind, _)| kind != spec.sort)
}

pub fn index(spec: &InputSpec, source: Source<'_>, name: &[u8]) -> Option<usize> {
    spec.sections
        .iter()
        .enumerate()
        .find(|(index, pattern)| {
            pattern.matches(name)
                && spec
                    .file
                    .scopes()
                    .is_none_or(|scope| scope.section_matches(*index, source))
        })
        .map(|(index, _)| index)
}

pub fn kind(spec: &InputSpec, source: Source<'_>, name: &[u8]) -> SortKind {
    index(spec, source, name)
        .and_then(|index| spec.pattern_sorts.get(index))
        .map_or(spec.sort, |&(kind, _)| kind)
}
