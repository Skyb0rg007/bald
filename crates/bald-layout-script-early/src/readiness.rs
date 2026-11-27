//! A definite-unavailability proof for GNU's early output header operands.
//!
//! This is deliberately an over-approximation of *availability*, not a new
//! expression evaluator. No scalar is guessed. Placement atoms and ordinary
//! assignments are credited immediately; input references are credited before
//! opening. Those choices can hide a rejection, but cannot invent one in the
//! supported eager, branch-free expressions. Any branch, self-reference, indirect LOADADDR, or
//! division makes the proof inapplicable. Normal layout retains those cases.
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::{ObjSym, PassInputs};
use bald_script_early::{Defined, FactKind};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, SecCommand};
use rustc_hash::{FxHashMap, FxHashSet};

#[derive(Default)]
struct State<'a> {
    // An absent name has no possible reference/definition yet. false marks
    // demand; true credits a possible definition. Availability is monotone.
    symbols: FxHashMap<&'a [u8], bool>,
    activated: FxHashSet<AssignId>,
}
impl<'a> State<'a> {
    fn expression(&mut self, expression: &'a Expr) -> bool {
        if let Expr::Sym(name) = expression {
            return *self.symbols.entry(name.as_bytes()).or_insert(false);
        }
        // GNU evaluates both binary operands, including && and ||. Iterating
        // every child before combining avoids short-circuiting reference effects.
        let mut ready = true;
        for child in expression.children() {
            ready &= self.expression(child);
        }
        ready
    }
    fn assign(&mut self, assignment: &'a Assign, opening: bool) {
        if assignment.is_dot() {
            if !opening {
                self.expression(&assignment.expr);
            }
            return;
        }
        let name = assignment.name.as_bytes();
        if assignment.provide && !self.activated.contains(&assignment.id) {
            // Do not visit an absent PROVIDE's RHS. A selected final PROVIDE
            // alone says nothing about its activation during early sizing.
            // A present, over-credited definition is also allowed to activate:
            // suppressing its RHS could otherwise lose real GNU references.
            if !self.symbols.contains_key(name) {
                return;
            }
            self.activated.insert(assignment.id);
        }
        let ready = self.expression(&assignment.expr);
        if ready || !assignment.provide {
            // Crediting an ordinary assignment even with an invalid RHS is a
            // safe over-approximation of GNU's new-hash-entry fake-zero rule.
            // There are no DEFINED/conditional expressions in a modeled script.
            self.symbols.insert(name, true);
        }
    }
    fn body(&mut self, body: &'a [SecCommand], opening: bool) {
        for command in body {
            match command {
                SecCommand::Assign(assignment) => self.assign(assignment, opening),
                SecCommand::Data(data) if !opening => {
                    self.expression(&data.expr);
                }
                SecCommand::Data(_) | SecCommand::Input(_) | SecCommand::Fill(_) => {}
            }
        }
    }
    fn assignments(&mut self, commands: &'a [Command], opening: bool) {
        for command in commands {
            match command {
                Command::Assign(assignment) => self.assign(assignment, opening),
                Command::Output(output) => self.body(&output.body, opening),
                Command::Assert(expression, _) if !opening => {
                    self.expression(expression);
                }
                Command::Assert(..) | Command::Discard(_) => {}
            }
        }
    }
}

#[expect(clippy::wildcard_enum_match_arm)]
fn supported(expression: &Expr) -> bool {
    !expression.any(&|node| match node {
        Expr::Cond(..)
        | Expr::Defined(_)
        | Expr::LoadAddr(_)
        | Expr::SegmentStart(..)
        | Expr::DataSegmentAlign(..)
        | Expr::DataSegmentRelroEnd(..)
        | Expr::DataSegmentEnd(_)
        | Expr::Log2Ceil(_) => true,
        Expr::Bin(op, _, _) => matches!(op, bald_script_operators::BinOp::Div | bald_script_operators::BinOp::Mod),
        Expr::Chain(_, tail) => tail
            .iter()
            .any(|(op, _)| matches!(op, bald_script_operators::BinOp::Div | bald_script_operators::BinOp::Mod)),
        _ => false,
    })
}
fn body_supported(body: &[SecCommand]) -> bool {
    body.iter().all(|command| match command {
        SecCommand::Assign(assignment) => assignment_supported(assignment),
        SecCommand::Data(data) => supported(&data.expr),
        SecCommand::Input(_) | SecCommand::Fill(_) => true,
    })
}
fn assignment_supported(assignment: &Assign) -> bool {
    supported(&assignment.expr) && (assignment.is_dot() || !assignment.expr.reads_value(assignment.name.as_bytes()))
}
fn has_provider(expression: &Expr, providers: &FxHashSet<&[u8]>) -> bool {
    expression.any(&|node| matches!(node, Expr::Sym(name) if providers.contains(name.as_bytes())))
}
fn input_reference(facts: &[Defined], assignment: AssignId) -> Option<bool> {
    let first = facts.partition_point(|fact| (fact.kind, fact.assignment) < (FactKind::Reference, Some(assignment)));
    facts[first..]
        .iter()
        .take_while(|fact| fact.kind == FactKind::Reference && fact.assignment == Some(assignment))
        .next()
        .map(|fact| fact.value || fact.boundary != usize::MAX)
}

pub(super) fn check(inputs: &PassInputs<'_>, outputs: &[OutputSection]) -> bald_error_core::Result<()> {
    let script = inputs.layout.sections;
    // First-pass-only, full-script GNU check. Default scripts and insertion,
    // class, overlay, and MEMORY ordering have additional visits not modeled.
    if inputs.lld
        || inputs.relocatable
        || inputs.previous_symbols.is_some()
        || script.default_precedes
        || script.insert().is_some()
        || script.classes.is_some()
        || !script.regions().is_empty()
        || !script.phdrs().is_empty()
        || !script.has_output_addresses()
    {
        return Ok(());
    }
    let commands = script.commands();
    if !script.symbol_assignments().any(|a| a.provide) {
        return Ok(());
    }
    // No allocation for scalar headers. Provider-bearing symbol headers use
    // one name index: avoid rescanning N assignments for each header symbol.
    if !commands
        .iter()
        .filter_map(Command::output)
        .any(|output| output.addr.iter().chain(&output.at).any(|e| e.any(&|node| matches!(node, Expr::Sym(_)))))
    {
        return Ok(());
    }
    let providers: FxHashSet<_> =
        script.symbol_assignments().filter(|a| a.provide).map(|a| a.name.as_bytes()).collect();
    if !commands
        .iter()
        .filter_map(Command::output)
        .any(|output| output.addr.iter().chain(&output.at).any(|e| has_provider(e, &providers)))
    {
        return Ok(());
    }
    // Without provider-to-provider reads, each demanded definition is ready
    // at its next visit, before allocation can revisit the demanding header.
    // The availability proof cannot reject such a flat provider graph.
    if !script.symbol_assignments().filter(|a| a.provide).any(|a| has_provider(&a.expr, &providers)) {
        return Ok(());
    }
    // Linker-reserved definitions can appear after this input snapshot. Keep
    // that namespace, including start/stop and ELF ABI symbols, outside proof.
    if providers.iter().any(|name| name.starts_with(b"_") || matches!(*name, b"end" | b"edata" | b"etext")) {
        return Ok(());
    }
    // Complete external-reference facts are required. In particular, absence
    // from final object_symbols is not evidence that an object/EXTERN never
    // referenced a provider later supplied by a script.
    let Some(facts) = inputs.layout.early_defined else { return Ok(()) };
    if script
        .symbol_assignments()
        .filter(|a| a.provide)
        .any(|a| input_reference(facts, a.id).is_none() && !bald_script_early::provided_at(facts, a.id))
    {
        return Ok(());
    }
    let mut output_names = FxHashSet::default();
    if !commands.iter().all(|command| match command {
        Command::Assign(assignment) => assignment_supported(assignment),
        Command::Assert(expression, _) => supported(expression),
        Command::Output(output) => {
            output_names.insert(output.name.as_bytes())
                && !output.noload
                && !output.nonalloc
                && !output.raw_contents
                && output.sh_type.is_none()
                && output.overlay.is_none()
                && !output.overwrite
                && !output.overwrite_orphan
                && !output.ordering_fragment
                && output.only_if_write.is_none()
                && output
                    .addr
                    .iter()
                    .chain(&output.at)
                    .chain(&output.align)
                    .chain(&output.subalign)
                    .chain(output.type_expression.as_deref())
                    .all(supported)
                && body_supported(&output.body)
        }
        Command::Discard(_) => true,
    }) {
        return Ok(());
    }
    prove(inputs, outputs, facts, &providers)
}

#[cold]
#[inline(never)]
fn prove<'a>(
    inputs: &'a PassInputs<'_>,
    outputs: &[OutputSection],
    facts: &'a [Defined],
    providers: &FxHashSet<&[u8]>,
) -> bald_error_core::Result<()> {
    let script = inputs.layout.sections;
    let mut state = State::default();
    for (name, symbol) in inputs.layout.object_symbols {
        // Every genuine input definition is credited before script opening.
        // This is intentionally earlier than GNU for later-positioned inputs.
        if !matches!(symbol, ObjSym::Undefined(_)) {
            state.symbols.insert(name.as_slice(), true);
        }
    }
    // Non-provider leaves may be supplied by later linker machinery. Grant
    // them immediately; this proof concerns only the ordered provider graph.
    for name in script.symbol_refs() {
        if !providers.contains(name) {
            state.symbols.insert(name, true);
        }
    }
    for assignment in script.symbol_assignments().filter(|a| a.provide) {
        if input_reference(facts, assignment.id) == Some(true) {
            state.symbols.entry(assignment.name.as_bytes()).or_insert(false);
        }
        if bald_script_early::provided_at(facts, assignment.id) {
            state.activated.insert(assignment.id);
            state.symbols.entry(assignment.name.as_bytes()).or_insert(false);
        }
    }
    // Grant initialization operands before opening. GNU's actual init_os and
    // input-SUBALIGN visits can be later; earlier demand is conservative here.
    for output in script.commands().iter().filter_map(Command::output) {
        for expression in output.align.iter().chain(&output.subalign).chain(output.type_expression.as_deref()) {
            state.expression(expression);
        }
    }
    // open_input_bfds; then lang_do_assignments(lang_mark_phase). The latter
    // visits DATA/ASSERT too, while neither evaluates section VMA/AT headers.
    state.assignments(script.commands(), true);
    state.assignments(script.commands(), false);
    // Exactly the marking and allocation visits; no arbitrary convergence or
    // chain-length cap. Repeating to a fixpoint would accept the invalid chain.
    for allocating in [false, true] {
        for (index, command) in script.commands().iter().enumerate() {
            match command {
                Command::Assign(assignment) => state.assign(assignment, false),
                Command::Assert(expression, _) => {
                    state.expression(expression);
                }
                Command::Output(output) => {
                    if let Some(address) = &output.addr {
                        let ready = state.expression(address);
                        if allocating && !ready && has_provider(address, providers) {
                            return Err(bald_error::message(
                                bald_error_core::ErrorKind::InvalidInvocation,
                                format!(
                                    "non constant or forward reference address expression for section {}",
                                    output.name
                                ),
                            ));
                        }
                    }
                    for expression in output.align.iter().chain(&output.subalign) {
                        state.expression(expression);
                    }
                    if let Some(load) = &output.at {
                        let ready = state.expression(load);
                        // GNU can skip an absent output's AT. Only prove an
                        // error for a body with unconditional emitted data or
                        // an actual nonempty output (before this pass settles).
                        let by_command = inputs.layout.by_command;
                        let first = by_command.partition_point(|&(command, _)| command < index);
                        let live = output.body.iter().any(|c| matches!(c, SecCommand::Data(d) if d.size != 0))
                            || by_command[first..]
                                .iter()
                                .take_while(|&&(command, _)| command == index)
                                .any(|&(_, section)| outputs[section.index()].size != 0);
                        if allocating && live && !ready && has_provider(load, providers) {
                            return Err(bald_error::message(
                                bald_error_core::ErrorKind::InvalidInvocation,
                                "nonconstant expression for load base",
                            ));
                        }
                    }
                    state.body(&output.body, false);
                }
                Command::Discard(_) => {}
            }
        }
    }
    Ok(())
}
