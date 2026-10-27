//! `--sort-section=name|alignment` over a linker script, as GNU ld's
//! `update_wild_statements` does it: an unsorted input description sorts
//! by the asked key, a sort by the other key gains it as the tiebreak, and
//! nested and init-priority sorts stay as written, and so does `SORT_NONE`.
//! `.init` and `.fini` are never sorted: each is one function split across
//! the crt files.
//!
//! The option is applied to each pattern's own sort (its composition is still
//! known there); the description summary is derived afterwards.

use bald_script_sections::{Command, SecCommand, Sections};
use bald_symbol_pattern::Pattern;

pub fn apply(sections: &mut Sections, by_alignment: bool) {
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
                        .resize(spec.sections.len(), (spec.sort, false));
                }
                for (pattern, (kind, none)) in spec.sections.iter().zip(&mut spec.pattern_sorts) {
                    if matches!(pattern, Pattern::Exact(name) if name == ".init" || name == ".fini")
                    {
                        continue;
                    }
                    *kind = bald_script_sort_policy::with_command_line(*kind, *none, by_alignment);
                }
                spec.sort = bald_script_sort_policy::summary(&spec.pattern_sorts);
                ranks.push((spec.rank, spec.sort));
            }
        }
    });
    for (rank, kind) in ranks {
        sections.set_sort_kind(rank, kind);
    }
}
