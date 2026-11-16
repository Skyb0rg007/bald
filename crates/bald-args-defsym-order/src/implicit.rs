//! Reconcile CLI and positional definitions after input expansion, while retaining
//! the values seen by earlier aliases. The ordinary numeric CLI path stays intact
//! when expansion discovers no positional assignment or layout.

use anyhow::{Context, Result};
use bald_args_elf::ElfArgs;
use bald_args_state::ElfDynamicState;
use bald_args_values::DefsymRhs;
use bald_input_script::{CliScriptEvent, ImplicitScript};
use bald_script_expr::{Assign, AssignId, DataCommandId, Expr};
use bald_script_sections::{Command, SecCommand, Sections};

/// Counts used by the existing direct-script definition finalization.
pub fn record_script_counts(state: &mut ElfDynamicState, default: bool) {
    state.defsyms_before_script = Some(if default {
        [usize::MAX; 3]
    } else {
        [state.defsyms.len(), state.defsym_aliases.len(), state.defsym_exprs.len()]
    });
}

/// Explicit script events must follow all preceding numeric CLI definitions.
pub fn before_script(state: &mut ElfDynamicState) {
    bald_input_script::cli::start(&mut state.cli_script_order, state.defsyms.len());
}

pub fn snapshot(sections: &mut Option<Sections>, state: &mut ElfDynamicState) {
    let freeze = sections.is_some() || !state.defsym_order.is_empty();
    let Some(order) = &mut state.cli_script_order else {
        return;
    };
    let mut definitions = false;
    for (_, event) in &mut order.events {
        match event {
            CliScriptEvent::Absolute(index) => {
                definitions = true;
                if freeze {
                    let (name, value) = &state.defsyms[*index];
                    *event = CliScriptEvent::Frozen(Box::new(Assign {
                        wrapped_name: None,
                        id: AssignId::from_u32(0),
                        name: name.clone().into(),
                        expr: Expr::Num(*value),
                        overlay_boundary: false,
                        provide: false,
                        hidden: false,
                    }));
                }
            }
            CliScriptEvent::Defsym(_) | CliScriptEvent::Frozen(_) => definitions = true,
            CliScriptEvent::Script(_) | CliScriptEvent::DeferredScript(_) => {}
        }
    }
    // One replacing script already has its final command program. Retain its
    // opening coordinates without cloning/rebuilding all section patterns.
    // Actual later implicit assignments still enter prepare's ordinary replay.
    if !definitions
        && order.memory.is_empty()
        && let Some(sections) = sections.as_mut()
        && sections.inserts.is_empty()
        && sections.regions().is_empty()
        && sections.aliases().is_empty()
        && positional_provides(sections)
        && let [(position, CliScriptEvent::Script(end))] = order.events.as_slice()
        && *end == sections.commands().len()
    {
        sections.cli_defined.set_positions(vec![*position; *end]);
        return;
    }
    if definitions || !order.memory.is_empty() || sections.as_ref().is_some_and(positional_provides) {
        order.original_sections.clone_from(sections);
    } else if sections.is_none() {
        state.cli_script_order = None;
    }
}

// A single late numeric write is redundant when the script defines that
// identical absolute value before any expression can observe it, and leaves it.
fn unchanged_numeric(
    order: &bald_input_script::CliScriptOrder,
    numbers: &[(String, u64)],
    scripts: &[ImplicitScript],
) -> bool {
    let ([(position, CliScriptEvent::Absolute(index))], [script]) = (order.events.as_slice(), scripts) else {
        return false;
    };
    if order.original_sections.is_some()
        || script.sections.is_some()
        || script.command_fragment.is_some()
        || script.applied_fragment
        || *position <= script.position
    {
        return false;
    }
    let Some((name, value)) = numbers.get(*index) else {
        return false;
    };
    let Some(first) = script.assignments.first() else {
        return false;
    };
    !first.provide
        && !first.hidden
        && first.name.as_bytes() == name.as_bytes()
        && matches!(first.expr, Expr::Num(n) if n == *value)
        && script.assignments[1..].iter().all(|assign| assign.name.as_bytes() != name.as_bytes())
}

pub struct OrderedCommands {
    // Newly synthesized assignments-only INSERTs have no source coordinates.
    source_layout: bool,
    commands: Vec<Command>,
    positions: Option<Vec<usize>>,
    cli_defined: bald_script_assignments::cli::Definitions,
    /// Starts and ends differ when CLI definitions separate source slices.
    boundaries: Vec<(usize, usize)>,
    lld: bool,
    gnu_bounds: Vec<(String, u64)>,
}

/// Restore the explicit script before CLI finalization, then assemble commands
/// in original argument order. INPUT-expanded scripts inherit their top-level
/// index; archive scan ranks cannot serve this purpose because groups share one.
pub fn prepare(elf: &mut ElfArgs, scripts: &[ImplicitScript]) -> Result<Option<OrderedCommands>> {
    // GNU provider observations share this cold carrier but contain no CLI
    // events; they must never enter the LLD command-history reconstruction.
    if elf.script.cli_script_order.as_ref().is_some_and(|order| order.events.is_empty()) {
        return Ok(None);
    }
    if elf.script.cli_script_order.is_none()
        && !elf.dynamic.defsyms.is_empty()
        && scripts.iter().any(|script| !script.assignments.is_empty() || script.sections.is_some())
    {
        bald_input_script::cli::start(&mut elf.script.cli_script_order, elf.dynamic.defsyms.len());
    }
    let Some(mut order) = elf.script.cli_script_order.take() else {
        return Ok(None);
    };
    // Disjoint literal programs commute. Keep their original append route;
    // no expression or declaration can observe a different intermediate value.
    if order.original_sections.is_none()
        && order.events.iter().all(|(_, event)| matches!(event, CliScriptEvent::Script(_)))
        && !scripts.is_empty()
        && let Some(original) = elf.script.script_sections.as_deref()
        && original.regions().is_empty()
        && original.phdrs().is_empty()
        && scripts.iter().all(|script| {
            script.sections.is_none() && script.command_fragment.is_none() && script.assignments.iter().all(literal)
        })
    {
        if let [script] = scripts
            && let [other] = script.assignments.as_slice()
            && original.commands().iter().all(|command| {
                matches!(command, Command::Assign(assign)
                if literal(assign) && assign.name != other.name)
            })
        {
            return Ok(None);
        }
        let names: rustc_hash::FxHashSet<_> =
            scripts.iter().flat_map(|script| &script.assignments).map(|assign| assign.name.as_bytes()).collect();
        if original.commands().iter().all(|command| {
            matches!(command, Command::Assign(assign)
            if literal(assign) && !names.contains(assign.name.as_bytes()))
        }) {
            return Ok(None);
        }
    }
    // With no CLI definitions, finalization leaves the command program intact.
    // Snapshot it only when input expansion actually discovers a positional
    // script, rather than cloning every ordinary explicit script at parse time.
    if order.original_sections.is_none()
        && order
            .events
            .iter()
            .any(|(_, event)| matches!(event, CliScriptEvent::Script(_) | CliScriptEvent::DeferredScript(_)))
        && scripts.iter().any(|script| {
            !script.assignments.is_empty() || script.sections.is_some() || script.command_fragment.is_some()
        })
    {
        order.original_sections = elf.script.script_sections.as_deref().cloned();
    }
    if unchanged_numeric(&order, &elf.dynamic.defsyms, scripts) {
        return Ok(None);
    }
    if order.original_sections.is_none()
        && !scripts.iter().any(|s| !s.assignments.is_empty() || s.sections.is_some() || s.command_fragment.is_some())
        && !order.events.iter().any(|(_, event)| matches!(event, CliScriptEvent::Frozen(_)))
    {
        return Ok(None);
    }
    let numbers = std::mem::take(&mut elf.dynamic.defsyms);
    elf.dynamic.defsym_aliases.clear();
    elf.script.defsyms_only = order.original_sections.is_none();
    if let (Some(original), Some(finalized)) = (&mut order.original_sections, &elf.script.script_sections) {
        original.set_overrides(finalized.overrides().clone());
        original.set_common_page_size(finalized.common_page_size());
        original.z = finalized.z;
        original.noinhibit_exec = finalized.noinhibit_exec;
        if finalized.discards_orphans() {
            original.set_discard_orphans();
        }
    }
    elf.script.script_sections = order.original_sections.clone().map(std::sync::Arc::new);
    // Appending layouts gives each source its own slice of the old program.
    // Replay may interleave CLI definitions and nested INPUT fragments with it.
    let original_len = order.original_sections.as_ref().map_or(0, |s| s.commands().len());
    let source_len =
        original_len + scripts.iter().filter_map(|s| s.sections.as_ref()).map(|s| s.commands().len()).sum::<usize>();
    let mut ordered = OrderedCommands {
        source_layout: source_len != 0,
        commands: Vec::new(),
        positions: (order.original_sections.as_ref().is_some_and(positional_provides)
            || scripts.iter().any(|script| script.sections.as_ref().is_some_and(positional_provides))
            || (order.original_sections.as_ref().is_some_and(queries)
                || scripts.iter().any(|script| {
                    script.sections.as_ref().is_some_and(queries)
                        || script
                            .assignments
                            .iter()
                            .any(|assign| assign.expr.any(&|expr| matches!(expr, Expr::Defined(_))))
                })))
        .then(Vec::new),
        cli_defined: Default::default(),
        lld: elf.linking.ld_lld,
        gnu_bounds: if elf.linking.ld_lld {
            Vec::new()
        } else {
            numbers
                .iter()
                .filter(|(name, _)| bald_script_linker_made::unconditional_bound(name.as_bytes()))
                .cloned()
                .collect()
        },
        boundaries: vec![(0, 0); source_len + 1],
    };
    // GNU moves preceding definitions with INSERT groups. Later CLI
    // definitions retain their order against the script's trailing commands.
    let mut leading = Vec::new();
    if !elf.linking.ld_lld
        && order
            .original_sections
            .as_ref()
            .is_some_and(|sections| sections.inserts.iter().any(|insert| !insert.section.is_empty()))
    {
        let mut seen_script = false;
        order.events.retain(|(_, event)| match event {
            CliScriptEvent::Defsym(_) | CliScriptEvent::Absolute(_) | CliScriptEvent::Frozen(_) => {
                if seen_script {
                    true
                } else {
                    leading.push(event.clone());
                    false
                }
            }
            CliScriptEvent::Script(_) | CliScriptEvent::DeferredScript(_) => {
                seen_script = true;
                true
            }
        });
    }
    let mut deferred = rustc_hash::FxHashMap::default();
    let mut command_start = 0;
    for (position, event) in &order.events {
        match event {
            CliScriptEvent::Script(end) => command_start = *end,
            CliScriptEvent::DeferredScript(end) => {
                deferred.insert(*position, command_start..*end);
                command_start = *end;
            }
            CliScriptEvent::Defsym(_) | CliScriptEvent::Absolute(_) | CliScriptEvent::Frozen(_) => {}
        }
    }
    let mut events = order.events.into_iter().peekable();
    let original = order.original_sections.as_ref().map(|s| s.commands().as_slice()).unwrap_or_default();
    let mut start = 0;
    for event in leading {
        ordered.event(event, original, &numbers, &mut start, false, 0)?;
    }
    // Positional assignments retain their argument position among explicit
    // script/defsym events. Positional layouts are still appended after the
    // explicit layout below, without moving their assignment-only neighbours.
    let mut layout_bases = rustc_hash::FxHashMap::default();
    let mut layout_base = original_len;
    for script in scripts {
        if let Some(layout) = &script.sections {
            layout_bases.insert((script.path.as_str(), script.position), layout_base);
            layout_base += layout.commands().len();
        }
        while events.peek().is_some_and(|(position, _)| *position <= script.position) {
            let (position, event) = events.next().unwrap();
            ordered.event(event, original, &numbers, &mut start, true, position)?;
        }
        if let Some((start, commands)) = &script.command_fragment {
            if script.applied_fragment {
                let range = &deferred[&script.position];
                let start = range.start + start;
                ordered.extend(&original[start..start + commands.len()], true, start, script.position);
                continue;
            }
            let base = layout_bases.get(&(script.path.as_str(), script.position)).copied();
            ordered.extend(commands, base.is_some(), base.unwrap_or(0) + start, script.position);
        } else if let Some(layout) = &script.sections {
            // ASSERT makes a parsed script a command program, but does not
            // make its outer statements a layout appended after every -T.
            if !ordered.lld && original_len != 0 && !outer_statements(layout) {
                continue;
            }
            if !ordered.lld && outer_statements(layout) {
                ordered.cli_defined.commands(ordered.commands.len()..ordered.commands.len() + layout.commands().len());
            }
            ordered.extend(
                layout.commands(),
                true,
                layout_bases[&(script.path.as_str(), script.position)],
                script.position,
            );
        } else {
            if !ordered.lld {
                ordered.cli_defined.commands(ordered.commands.len()..ordered.commands.len() + script.assignments.len());
            }
            if let Some(positions) = &mut ordered.positions {
                positions.extend(std::iter::repeat_n(script.position, script.assignments.len()));
            }
            ordered.commands.extend(script.assignments.iter().cloned().map(Command::Assign));
        }
    }
    for (position, event) in events {
        ordered.event(event, original, &numbers, &mut start, true, position)?;
    }
    ordered.extend(&original[start..], true, start, usize::MAX);
    if !ordered.lld && original_len != 0 {
        for script in scripts {
            if let Some(layout) = &script.sections
                && !outer_statements(layout)
            {
                ordered.extend(
                    layout.commands(),
                    true,
                    layout_bases[&(script.path.as_str(), script.position)],
                    script.position,
                );
            }
        }
    }
    Ok(Some(ordered))
}

impl OrderedCommands {
    fn extend(&mut self, commands: &[Command], source: bool, start: usize, position: usize) {
        if let Some(positions) = &mut self.positions {
            positions.extend(std::iter::repeat_n(position, commands.len()));
        }
        for (index, command) in commands.iter().enumerate() {
            if source {
                self.boundaries[start + index].0 = self.commands.len();
            }
            self.commands.push(command.clone());
            if source {
                self.boundaries[start + index + 1].1 = self.commands.len();
            }
        }
    }

    fn event(
        &mut self,
        event: CliScriptEvent,
        original: &[Command],
        numbers: &[(String, u64)],
        start: &mut usize,
        source: bool,
        position: usize,
    ) -> Result<()> {
        if let Some(positions) = &mut self.positions
            && matches!(event, CliScriptEvent::Absolute(_) | CliScriptEvent::Frozen(_) | CliScriptEvent::Defsym(_))
        {
            positions.push(position);
        }
        if matches!(event, CliScriptEvent::Absolute(_) | CliScriptEvent::Frozen(_) | CliScriptEvent::Defsym(_)) {
            self.cli_defined.command(self.commands.len());
        }
        match event {
            CliScriptEvent::Script(end) => {
                self.extend(&original[*start..end], source, *start, position);
                *start = end;
            }
            CliScriptEvent::DeferredScript(end) => *start = end,
            CliScriptEvent::Absolute(index) => {
                let (name, value) = &numbers[index];
                if self.lld {
                    self.cli_defined.insert(name.as_bytes());
                }
                self.commands.push(Command::Assign(Assign {
                    wrapped_name: None,
                    id: AssignId::from_u32(0),
                    name: name.clone().into(),
                    expr: Expr::Num(*value),
                    overlay_boundary: false,
                    provide: false,
                    hidden: false,
                }));
            }
            CliScriptEvent::Frozen(assign) => {
                if self.lld {
                    self.cli_defined.insert(assign.name.as_bytes());
                }
                self.commands.push(Command::Assign(*assign));
            }
            CliScriptEvent::Defsym(text) => {
                let (name, rhs) = bald_args_values::parse_defsym(&text, self.lld)?;
                if self.lld {
                    self.cli_defined.insert(name.as_bytes());
                }
                let expr = match rhs {
                    DefsymRhs::Abs(value) => Expr::Num(value),
                    DefsymRhs::Alias(target) => Expr::Sym(target.into()),
                    DefsymRhs::Expr(text) => bald_script::parse_expression_for(&text, self.lld)
                        .with_context(|| format!("--defsym {name}={text}"))?,
                };
                let expr = bald_args_defsym_lex::command_line(expr, self.lld);
                self.commands.push(Command::Assign(Assign {
                    wrapped_name: None,
                    id: AssignId::from_u32(0),
                    name: name.into(),
                    expr,
                    overlay_boundary: false,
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
    let synthetic = elf.script.script_sections.is_none();
    let sections = elf.script.script_sections.get_or_insert_with(|| {
        elf.script.defsyms_only = true;
        let mut sections = Sections::from_parsed(
            Vec::new(),
            Vec::new(),
            vec![bald_script_decls::Insert { start: 0, after: true, section: Default::default(), end: 0 }],
            Vec::new(),
            Vec::new(),
            Vec::new(),
        );
        sections.default_precedes = !elf.linking.ld_lld;
        sections.default_bounds_provided = elf.output_kind.is_shared();
        std::sync::Arc::new(sections)
    });
    let sections = std::sync::Arc::make_mut(sections);
    for insert in &mut sections.inserts {
        let empty = insert.start == insert.end;
        if !synthetic
            && ordered.source_layout
            && let Some(&(start, previous_end)) = ordered.boundaries.get(insert.start)
        {
            // GNU carries intervening CLI/implicit assignments with the next
            // INSERT slice; its source command starts after those new events.
            insert.start = if ordered.lld { start } else { previous_end };
        }
        if insert.section.is_empty() {
            insert.end = ordered.commands.len();
        } else if empty {
            insert.end = insert.start;
        } else if let Some(&(_, end)) = ordered.boundaries.get(insert.end) {
            insert.end = end;
        }
    }
    if !elf.linking.ld_lld
        && let Some(insert) = sections.inserts.first_mut()
    {
        insert.start = 0;
    }
    if !elf.linking.ld_lld && sections.default_precedes && sections.inserts.iter().all(|i| i.section.is_empty()) {
        ordered.cli_defined.move_commands_first(&mut ordered.commands);
    }
    let mut next = 0;
    let mut flags = Vec::new();
    let mut next_data = 0;
    let mut renumber_input = |input: &mut bald_script_sections::InputSpec| {
        input.rank = bald_script_sections::InputSpecId::from_usize_unchecked(flags.len());
        flags.push((input.keep, input.sort, input.file_sort));
    };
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
                    } else if let SecCommand::Input(input) = command {
                        renumber_input(input);
                    } else if let SecCommand::Data(data) = command {
                        data.id = DataCommandId::from_u32(next_data);
                        next_data += 1;
                    }
                }
            }
            Command::Discard(inputs) => inputs.iter_mut().for_each(&mut renumber_input),
            Command::Assert(..) => {}
        }
    }
    sections.replace_spec_flags(flags);
    sections.replace_commands(ordered.commands);
    sections.cli_defined = ordered.cli_defined;
    if let Some(positions) = ordered.positions {
        sections.cli_defined.set_positions(positions);
    }
    sections.lld = elf.linking.ld_lld;
    elf.dynamic
        .defsyms
        .extend(ordered.gnu_bounds.into_iter().filter(|(name, _)| sections.default_overrides(name.as_bytes())));
    if elf.linking.ld_lld {
        bald_script_wrap::roots::original_reads(
            Some(sections),
            &[],
            &elf.dynamic.wrap,
            &mut elf.dynamic.wrap_script_reads,
        );
        // The commands were rebuilt from the options' text: under LLD an
        // assignment to a wrapped name defines its wrapper, as before ordering.
        bald_script_wrap::rename_assignments(Some(sections), &mut [], &elf.dynamic.wrap);
    }
    bald_script_wrap::rename_references(Some(sections), &mut [], &elf.dynamic.wrap);
    if let order @ (bald_args_elf::SectionOrder::SortByName | bald_args_elf::SectionOrder::SortByAlignment) =
        &elf.layout.section_order
    {
        bald_script_sort_section::apply(sections, *order == bald_args_elf::SectionOrder::SortByAlignment);
    }
}

fn literal(assign: &Assign) -> bool {
    !assign.is_dot() && !assign.provide && !assign.hidden && matches!(assign.expr, Expr::Num(_))
}

fn outer_statements(sections: &Sections) -> bool {
    sections.regions().is_empty()
        && sections.phdrs().is_empty()
        && sections.inserts.iter().all(|insert| insert.section.is_empty())
        && sections.commands().iter().all(|command| matches!(command, Command::Assign(_) | Command::Assert(..)))
}
fn positional_provides(sections: &Sections) -> bool {
    !sections.lld && sections.symbol_assignments().any(|assignment| assignment.provide)
}

fn queries(sections: &Sections) -> bool {
    sections
        .effective_assignments()
        .any(|assign| !matches!(assign.expr, Expr::Num(_)) && assign.expr.any(&|expr| matches!(expr, Expr::Defined(_))))
}
