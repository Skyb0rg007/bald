//! Reconcile CLI and positional definitions after input expansion, while retaining
//! the values seen by earlier aliases. The ordinary numeric CLI path stays intact
//! when expansion discovers no positional assignment or layout.

use anyhow::{Context, Result, bail};
use bald_args_elf::ElfArgs;
use bald_args_state::ElfDynamicState;
use bald_args_values::DefsymRhs;
use bald_input_script::{CliScriptEvent, ImplicitScript};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, SecCommand, Sections};

/// Counts used by the existing direct-script definition finalization.
pub fn record_script_counts(state: &mut ElfDynamicState, default: bool) {
    state.defsyms_before_script = Some(if default {
        [usize::MAX; 3]
    } else {
        [
            state.defsyms.len(),
            state.defsym_aliases.len(),
            state.defsym_exprs.len(),
        ]
    });
}

pub fn snapshot(sections: &Option<Sections>, state: &mut ElfDynamicState) {
    let Some(order) = &mut state.cli_script_order else {
        return;
    };
    if order
        .events
        .iter()
        .any(|(_, event)| matches!(event, CliScriptEvent::Defsym(_)))
    {
        order.original_sections.clone_from(sections);
    } else {
        state.cli_script_order = None;
    }
}

pub struct OrderedCommands {
    commands: Vec<Command>,
    /// New command ends for each old boundary in the selected layout.
    boundaries: Vec<usize>,
}

/// Restore the explicit script before CLI finalization, then assemble commands
/// in original argument order. INPUT-expanded scripts inherit their top-level
/// index; archive scan ranks cannot serve this purpose because groups share one.
pub fn prepare(elf: &mut ElfArgs, scripts: &[ImplicitScript]) -> Result<Option<OrderedCommands>> {
    // GNU provider observations share this cold carrier but contain no CLI
    // events; they must never enter the LLD command-history reconstruction.
    if elf
        .script
        .cli_script_order
        .as_ref()
        .is_some_and(|order| order.events.is_empty())
    {
        return Ok(None);
    }
    let Some(mut order) = elf.script.cli_script_order.take() else {
        return Ok(None);
    };
    if !scripts
        .iter()
        .any(|s| !s.assignments.is_empty() || s.sections.is_some() || s.command_fragment.is_some())
    {
        return Ok(None);
    }
    elf.dynamic.defsyms.clear();
    elf.dynamic.defsym_aliases.clear();
    elf.script.defsyms_only = false;
    if let (Some(original), Some(finalized)) =
        (&mut order.original_sections, &elf.script.script_sections)
    {
        original.set_overrides(finalized.overrides().clone());
        original.set_common_page_size(finalized.common_page_size());
        original.norelro = finalized.norelro;
        if finalized.discards_orphans() {
            original.set_discard_orphans();
        }
    }
    elf.script.script_sections = order.original_sections.clone().map(std::sync::Arc::new);
    let source = scripts.iter().position(|s| s.sections.is_some());
    let source_path = source.map(|index| scripts[index].path.as_str());
    let source_len = source.map_or_else(
        || {
            order
                .original_sections
                .as_ref()
                .map_or(0, |s| s.commands.len())
        },
        |index| scripts[index].sections.as_ref().unwrap().commands.len(),
    );
    let mut ordered = OrderedCommands {
        commands: Vec::new(),
        boundaries: vec![0; source_len + 1],
    };
    let mut deferred = rustc_hash::FxHashMap::default();
    let mut command_start = 0;
    for (position, event) in &order.events {
        match event {
            CliScriptEvent::Script(end) => command_start = *end,
            CliScriptEvent::DeferredScript(end) => {
                deferred.insert(*position, command_start..*end);
                command_start = *end;
            }
            CliScriptEvent::Defsym(_) => {}
        }
    }
    let mut events = order.events.into_iter().peekable();
    let original = order
        .original_sections
        .as_ref()
        .map(|s| s.commands.as_slice())
        .unwrap_or_default();
    let mut start = 0;
    for (index, script) in scripts.iter().enumerate() {
        while events
            .peek()
            .is_some_and(|(position, _)| *position <= script.position)
        {
            let (_, event) = events.next().unwrap();
            ordered.event(event, original, &mut start, source.is_none())?;
        }
        if let Some((start, commands)) = &script.command_fragment {
            if script.applied_fragment {
                let range = &deferred[&script.position];
                let start = range.start + start;
                ordered.extend(
                    &original[start..start + commands.len()],
                    source.is_none(),
                    start,
                );
                continue;
            }
            ordered.extend(commands, source_path == Some(script.path.as_str()), *start);
        } else if let Some(layout) = &script.sections {
            ordered.extend(&layout.commands, source == Some(index), 0);
        } else {
            ordered
                .commands
                .extend(script.assignments.iter().cloned().map(Command::Assign));
        }
    }
    for (_, event) in events {
        ordered.event(event, original, &mut start, source.is_none())?;
    }
    ordered.extend(&original[start..], source.is_none(), start);
    Ok(Some(ordered))
}

impl OrderedCommands {
    fn extend(&mut self, commands: &[Command], source: bool, start: usize) {
        if source {
            self.boundaries[start] = self.commands.len();
        }
        for (index, command) in commands.iter().enumerate() {
            self.commands.push(command.clone());
            if source {
                self.boundaries[start + index + 1] = self.commands.len();
            }
        }
    }

    fn event(
        &mut self,
        event: CliScriptEvent,
        original: &[Command],
        start: &mut usize,
        source: bool,
    ) -> Result<()> {
        match event {
            CliScriptEvent::Script(end) => {
                self.extend(&original[*start..end], source, *start);
                *start = end;
            }
            CliScriptEvent::DeferredScript(end) => *start = end,
            CliScriptEvent::Defsym(text) => {
                let (name, rhs) = bald_args_values::parse_defsym(&text, true)?;
                let expr = match rhs {
                    DefsymRhs::Abs(value) => Expr::Num(value),
                    DefsymRhs::Alias(target) => Expr::Sym(target.into()),
                    DefsymRhs::Expr(text) => bald_script::parse_expression_for(&text, true)
                        .with_context(|| format!("--defsym {name}={text}"))?,
                };
                if expr.reads_dot() {
                    bail!("--defsym {text}: the location counter has no value outside SECTIONS");
                }
                self.commands.push(Command::Assign(Assign {
                    id: AssignId::from_u32(0),
                    name: name.into(),
                    expr,
                    provide: false,
                    hidden: false,
                }));
            }
        }
        Ok(())
    }
}

/// Keep the selected layout's declarations and policies, replacing only its
/// command program with the complete argument-order history.
pub fn finish(elf: &mut ElfArgs, ordered: Option<OrderedCommands>) {
    let Some(mut ordered) = ordered else {
        return;
    };
    elf.dynamic.defsyms.clear();
    elf.dynamic.defsym_aliases.clear();
    let sections = elf.script.script_sections.get_or_insert_with(|| {
        elf.script.defsyms_only = true;
        std::sync::Arc::new(Sections::from_parsed(
            Vec::new(),
            Vec::new(),
            vec![bald_script_decls::Insert {
                after: true,
                section: Default::default(),
                end: 0,
            }],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        ))
    });
    let sections = std::sync::Arc::make_mut(sections);
    for insert in &mut sections.inserts {
        if insert.section.is_empty() {
            insert.end = ordered.commands.len();
        } else if let Some(&end) = ordered.boundaries.get(insert.end) {
            insert.end = end;
        }
    }
    let mut next = 0;
    let mut renumber = |assign: &mut Assign| {
        assign.id = AssignId::from_u32(next);
        next += 1;
    };
    for command in &mut ordered.commands {
        match command {
            Command::Assign(assign) => renumber(assign),
            Command::Output(output) => {
                for command in &mut output.body {
                    if let SecCommand::Assign(assign) = command {
                        renumber(assign);
                    }
                }
            }
            Command::Discard(_) | Command::Assert(..) => {}
        }
    }
    sections.replace_commands(ordered.commands);
    sections.lld = true;
    bald_script_wrap::rename_references(Some(sections), &mut [], &elf.dynamic.wrap);
    if let order @ (bald_args_elf::SectionOrder::SortByName
    | bald_args_elf::SectionOrder::SortByAlignment) = &elf.layout.section_order
    {
        bald_script_sort_section::apply(
            sections,
            *order == bald_args_elf::SectionOrder::SortByAlignment,
        );
    }
}
