//! `--sort-section=name|alignment` over a linker script, as GNU ld's
//! `update_wild_statements` does it: an unsorted input description sorts
//! by the asked key, a sort by the other key gains it as the tiebreak, and
//! nested and init-priority sorts stay as written, and so does `SORT_NONE`.
//! `.init` and `.fini` are never sorted: each is one function split across
//! the crt files.

use bald_script_sections::{Command, SecCommand, Sections, SortKind};
use bald_symbol_pattern::Pattern;

pub fn apply(sections: &mut Sections, by_alignment: bool) {
    let by = if by_alignment {
        SortKind::ByAlignment
    } else {
        SortKind::ByName
    };
    let mut ranks = Vec::new();
    for command in &sections.commands {
        let Command::Output(output) = command else {
            continue;
        };
        for item in &output.body {
            let SecCommand::Input(spec) = item else {
                continue;
            };
            let crt = spec.sections.iter().any(|pattern| {
                matches!(pattern, Pattern::Exact(name) if name == ".init" || name == ".fini")
            });
            // An explicit `SORT_NONE` keeps input order.
            if !crt && !spec.sort_none {
                ranks.push(spec.rank);
            }
        }
    }
    for rank in ranks {
        let kind = match (sections.sort_kind(rank), by) {
            (SortKind::None, by) => by,
            (SortKind::ByName, SortKind::ByAlignment) => SortKind::ByNameThenAlignment,
            (SortKind::ByAlignment, SortKind::ByName) => SortKind::ByAlignmentThenName,
            (kind, _) => kind,
        };
        sections.set_sort_kind(rank, kind);
    }
}
