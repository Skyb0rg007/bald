//! `--sort-section=name|alignment` over a linker script, as GNU ld's
//! `update_wild_statements` does it: an unsorted input description sorts
//! by the asked key, a sort by the other key gains it as the tiebreak, and
//! nested and init-priority sorts stay as written, and so does `SORT_NONE`.
//! `.init` and `.fini` are never sorted: each is one function split across
//! the crt files.

use bald_script_sections::{Command, SecCommand, Sections};
use bald_script_sort_kind::{SectionOrder, SortKind};
use bald_symbol_pattern::Pattern;

pub fn apply(sections: &mut Sections, by_alignment: bool) {
    let lld = sections.lld;
    let by = if by_alignment {
        SortKind::ByAlignment
    } else {
        SortKind::ByName
    };
    let mut ranks = Vec::new();
    sections.edit_commands(|commands| {
        for command in commands {
            let Command::Output(output) = command else {
                continue;
            };
            for item in &mut output.body {
                let SecCommand::Input(spec) = item else {
                    continue;
                };
                if spec.pattern_sorts.is_empty() {
                    spec.pattern_sorts
                        .resize(spec.sections.len(), (spec.sort, spec.sort_none));
                }
                let all_none = spec.pattern_sorts.iter().all(|&(_, none)| none);
                for (pattern, (kind, none)) in spec.sections.iter().zip(&mut spec.pattern_sorts) {
                    if *none && (lld || all_none)
                        || matches!(pattern, Pattern::Exact(name) if name == ".init" || name == ".fini")
                    {
                        continue;
                    }
                    *kind = match (*kind, by) {
                        (SortKind::None, by) => by,
                        (SortKind::Lld { outer, inner: None }, _) => SortKind::Lld {
                            outer,
                            inner: Some(if by_alignment {
                                SectionOrder::Alignment
                            } else {
                                SectionOrder::Name
                            }),
                        },
                        (SortKind::ByAlignmentWithReverse, SortKind::ByName) => {
                            SortKind::ByAlignmentThenNameReverse
                        }
                        (SortKind::ByName, SortKind::ByAlignment) => SortKind::ByNameThenAlignment,
                        (SortKind::ByAlignment, SortKind::ByName) => SortKind::ByAlignmentThenName,
                        (kind, _) => bald_script_sort_policy::command_line(kind, by_alignment),
                    };
                }
                spec.sort = spec
                    .pattern_sorts
                    .iter()
                    .map(|&(kind, _)| kind)
                    .find(|kind| *kind != SortKind::None)
                    .unwrap_or(SortKind::None);
                ranks.push((spec.rank, spec.sort));
            }
        }
    });
    for (rank, kind) in ranks {
        sections.set_sort_kind(rank, kind);
    }
}
