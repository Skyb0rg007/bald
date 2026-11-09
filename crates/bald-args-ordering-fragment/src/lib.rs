//! Insert GNU ordering fragments as complete script bodies, not pattern ranks.
use anyhow::{Result, ensure};
use bald_script_sections::{Command, InputSpec, InputSpecId, SecCommand};
use bald_script_sort_kind::{FileSort, SortKind};

#[cold]
pub fn apply(elf: &mut bald_args_elf::ElfArgs) -> Result<()> {
    if elf.linking.ld_lld || elf.output_kind.is_relocatable() {
        return Ok(());
    }
    let Some(mut fragment) = elf.layout.section_ordering_script.take() else { return Ok(()) };
    let base = elf.script.script_sections.take().map(std::sync::Arc::unwrap_or_clone);
    let replacing = base.as_ref().is_some_and(|base| base.commands().iter().any(|c| c.output().is_some()));
    for output in fragment.commands().iter().filter_map(Command::output) {
        let exists = if replacing {
            base.as_ref().unwrap().commands().iter().filter_map(Command::output).any(|o| o.name == output.name)
        } else {
            bald_script_decls::default_script_section(output.name.as_bytes())
        };
        ensure!(exists, "section-ordering-file: output section {} must already exist", output.name);
    }
    let combined = if replacing {
        let base = base.unwrap();
        let end = base.commands().len();
        let mut combined = bald_script_append::append(base, *fragment);
        combined.edit_commands(|commands| {
            let tail = commands.split_off(end);
            for command in tail {
                if let Command::Output(mut addition) = command {
                    let target = commands
                        .iter_mut()
                        .find_map(|command| match command {
                            Command::Output(output) if output.name == addition.name => Some(output),
                            Command::Output(_) | Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
                        })
                        .unwrap();
                    addition.body.append(&mut target.body);
                    target.body = addition.body;
                } else {
                    commands.push(command);
                }
            }
        });
        let count = combined.commands().len();
        for insert in &mut combined.inserts {
            insert.end = insert.end.min(count);
        }
        combined
    } else {
        let mut flags: Vec<_> = (0..fragment.spec_count())
            .map(|index| {
                let rank = InputSpecId::from_usize_unchecked(index);
                (false, fragment.sort_kind(rank), fragment.file_sort(rank))
            })
            .collect();
        for spec in fragment.commands().iter().flat_map(Command::input_specs) {
            flags[spec.rank.index()].0 = spec.keep;
        }
        fragment.edit_commands(|commands| {
            for output in commands.iter_mut().filter_map(|command| match command {
                Command::Output(output) => Some(output),
                Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => None,
            }) {
                output.ordering_fragment = true;
                output.overwrite_orphan = true;
                let rank = InputSpecId::from_usize_unchecked(flags.len());
                flags.push((false, SortKind::None, FileSort::None));
                output.body.push(SecCommand::Input(InputSpec {
                    rank,
                    file: bald_script_file_match::FilePattern::parse("*"),
                    exclude: Vec::new(),
                    sections: vec![bald_symbol_pattern::Pattern::Any],
                    common: output.name.as_bytes() == b".bss",
                    keep: false,
                    sort: SortKind::None,
                    pattern_sorts: vec![(SortKind::None, false)],
                    file_sort: FileSort::None,
                    want_flags: 0,
                    reject_flags: 0,
                }));
            }
        });
        fragment.replace_spec_flags(flags);
        let mut combined = match base {
            Some(base) => bald_script_append::append(base, *fragment),
            None => *fragment,
        };
        combined.default_precedes = true;
        combined.inserts = vec![bald_script_decls::Insert {
            start: 0,
            end: combined.commands().len(),
            after: true,
            section: Default::default(),
        }];
        combined
    };
    elf.script.defsyms_only = false;
    elf.script.script_sections = Some(std::sync::Arc::new(combined));
    Ok(())
}
