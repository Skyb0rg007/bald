//! GNU built-in ELF script cursors and symbol bindings.
mod owners;
pub mod provide;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::PassResult;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;

/// A built-in cursor keeps its section owner even when alignment moves its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub value: u64,
    pub(crate) owner: Option<OutputSectionId>,
}
/// Values observed before appended positional commands and after relaxation.
pub struct DefaultCursor {
    pub(crate) exec: Binding,
    pub(crate) file: Binding,
    pub(crate) bss: Binding,
    pub(crate) image: Binding,
    pub tail: Binding,
    entry: EntryPlan,
    pub queries: bald_script_early::defaults::Queries,
}
#[derive(Default)]
struct EntryPlan {
    has_output: bool,
    commands: Vec<EntryCommand>,
    owners: Option<owners::BodyOwners>,
}
#[derive(Clone, Copy)]
enum EntryCommand {
    Insert,
    Leading,
    Cli,
    Dot,
    Output { zero: bool, unobserved: bool },
}
impl DefaultCursor {
    fn prepare(&mut self, script: &Sections) {
        use bald_script_sections::{Command, SecCommand};
        let mut leading = false;
        self.entry.has_output = false;
        self.entry.commands = script
            .commands()
            .iter()
            .enumerate()
            .map(|(index, command)| {
                if script.insert_groups().any(|(insert, range)| !insert.section.is_empty() && range.contains(&index)) {
                    return EntryCommand::Insert;
                }
                match command {
                    Command::Output(output) => {
                        self.entry.has_output = true;
                        EntryCommand::Output {
                            zero: leading || output.addr.is_some(),
                            unobserved: output.addr.is_none()
                                && output.body.iter().all(|c| matches!(c, SecCommand::Input(_))),
                        }
                    }
                    Command::Assign(_) if script.cli_defined.is_command(index) => EntryCommand::Cli,
                    Command::Assign(a) if a.is_dot() => {
                        leading = true;
                        EntryCommand::Dot
                    }
                    Command::Assign(_) | Command::Discard(_) | Command::Assert(..) => {
                        leading = true;
                        EntryCommand::Leading
                    }
                }
            })
            .collect();
    }
    /// Resolve an empty body's owner without scanning descriptions or outputs.
    pub fn empty_owner(&self, command: usize, previous: Option<usize>) -> Option<usize> {
        self.entry.owners.as_ref().map_or(previous, |owners| owners.owner(command, previous))
    }
    /// Enter appended commands using a plan prepared once for the whole pass.
    pub fn enter(
        &self,
        event: bald_layout_script_state::Event,
        dots: &mut bald_script_symbol_types::offsets::DotSections,
        pending: &mut bool,
    ) -> Option<u64> {
        let index = match event {
            bald_layout_script_state::Event::Command(index)
            | bald_layout_script_state::Event::Section(_, Some(index)) => index,
            bald_layout_script_state::Event::Section(..) => return None,
        };
        if matches!(self.entry.commands[index], EntryCommand::Cli) {
            dots.previous = None;
            return (index == 0).then_some(0);
        }
        if matches!(self.entry.commands[index], EntryCommand::Insert) {
            return None;
        }
        if !*pending {
            return None;
        }
        if !self.entry.has_output {
            *pending = false;
            return Some(0);
        }
        dots.previous = self.tail.owner.map(OutputSectionId::index);
        Some(match self.entry.commands[index] {
            EntryCommand::Output { zero, unobserved } => {
                *pending = unobserved && !matches!(event, bald_layout_script_state::Event::Section(..));
                if zero { 0 } else { self.tail.value }
            }
            EntryCommand::Dot => {
                *pending = false;
                0
            }
            EntryCommand::Leading => self.image.value,
            EntryCommand::Cli | EntryCommand::Insert => 0,
        })
    }
}
/// Compute a pass's built-in cursor without extending the shared pass state.
pub fn for_pass(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &mut [OutputSection],
    arch: bald_elf_types::Arch,
) -> Option<DefaultCursor> {
    if inputs.relocatable || !inputs.layout.sections.default_precedes || inputs.layout.sections.lld {
        return None;
    }
    if matches!(arch, bald_elf_types::Arch::X86 | bald_elf_types::Arch::X86_64) {
        for output in outputs.iter_mut().filter(|output| {
            output.name.as_ref() == b".bss"
                && output.script_index().is_none()
                && output.size != 0
                && output.is_nobits()
                && output.flags & bald_elf_types::SHF_ALLOC != 0
        }) {
            if let Some(end) =
                output.addr.checked_add(output.size).and_then(|end| end.checked_add(arch.word_size() - 1))
            {
                output.size = (end & !(arch.word_size() - 1)) - output.addr;
            }
        }
    }
    let layout = &inputs.layout;
    let mut cursor =
        positional(layout.sections, outputs, layout.order, (arch, layout.page, layout.segments.separate_code));
    if let Some(cursor) = cursor.as_mut() {
        cursor.queries = bald_script_early::defaults::Queries::new(layout.sections, layout.early_defined, |id| {
            layout.provided_symbols.contains(&id)
        });
        cursor.entry.owners = owners::BodyOwners::prepare(inputs, outputs);
    }
    cursor
}
/// Only GNU implicit scripts run after the built-in script.
pub(crate) fn positional(
    script: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    options: (bald_elf_types::Arch, u64, bool),
) -> Option<DefaultCursor> {
    (script.default_precedes && !script.lld).then(|| {
        let mut cursor = cursor(outputs, order, options);
        inserted_image(&mut cursor, script, outputs, order, options);
        if !script.overrides().sections.is_empty() {
            cursor.tail.value = overridden_tail(script, outputs, (options.0, options.1), cursor.image.value);
        }
        cursor.prepare(script);
        cursor
    })
}
/// Empty default descriptions still evaluate command-line addresses in the
/// sizing pass. Their final removal must not erase that cursor history.
fn overridden_tail(
    script: &Sections,
    outputs: &[OutputSection],
    (arch, page): (bald_elf_types::Arch, u64),
    mut dot: u64,
) -> u64 {
    let names = [b".data".as_slice(), b".bss", b".lbss", b".lrodata", b".ldata"];
    let names = &names[..if arch == bald_elf_types::Arch::X86_64 { 5 } else { 2 }];
    let present =
        |name: &[u8]| outputs.iter().any(|o| o.name.as_ref() == name && o.size != 0 && o.script_index().is_none());
    let first = names.iter().rposition(|name| present(name)).map_or(0, |at| at + 1);
    for (stage, name) in names.iter().enumerate().skip(first) {
        if let Some(address) = script.overrides().section(name) {
            dot = address;
        } else if stage >= 3 {
            dot = bald_arithmetic::align_up_pow2(dot, page).wrapping_add(dot & (page - 1));
        }
        if matches!(stage, 1 | 2 | 4) {
            dot = bald_arithmetic::align_up_pow2(dot, arch.word_size());
        }
    }
    dot
}
/// Replay the allocated default-script tail, including empty large sections.
pub fn cursor(
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    (arch, page, separate_code): (bald_elf_types::Arch, u64, bool),
) -> DefaultCursor {
    let builtins: Vec<_> = order
        .iter()
        .copied()
        .filter(|id| {
            let output = &outputs[id.index()];
            output.flags & bald_elf_types::SHF_ALLOC != 0
                && output.script_index().is_none()
                && !(output.flags & bald_elf_types::SHF_TLS != 0 && output.is_nobits())
        })
        .collect();
    let end = |id: OutputSectionId| outputs[id.index()].addr + outputs[id.index()].size;
    let mut file = builtins.iter().copied().filter(|id| !outputs[id.index()].is_nobits());
    let has_data = file
        .clone()
        .any(|id| outputs[id.index()].size != 0 && outputs[id.index()].flags & bald_elf_types::SHF_WRITE != 0);
    let mut file_value = file.clone().map(end).next_back().unwrap_or(0);
    let mut file_owner = file.rfind(|id| outputs[id.index()].size != 0);
    let bss = builtins.iter().copied().find(|id| outputs[id.index()].name.as_ref() == b".bss");
    if !has_data {
        // DATA_SEGMENT_ALIGN still advances dot when .data has no inputs.
        // With separate code the RO/RW boundary starts a fresh page; without
        // it the shared file page retains the read-only end's page offset.
        file_value = bald_arithmetic::align_up_pow2(file_value, page).wrapping_add(if separate_code {
            0
        } else {
            file_value & (page - 1)
        });
        file_owner = bss.filter(|id| outputs[id.index()].size != 0).or(file_owner);
    }
    let image_value = bald_arithmetic::align_up_pow2(
        builtins.last().copied().map(end).unwrap_or(0).max(file_value),
        arch.word_size(),
    );
    let image_owner = builtins.iter().copied().rfind(|id| outputs[id.index()].size != 0);
    let mut tail = image_value;
    if arch == bald_elf_types::Arch::X86_64 {
        // An empty output's explicit address participates in the early sizing
        // walk, although relaxation later removes it from the final bounds.
        let large = builtins.iter().rposition(|id| {
            matches!(outputs[id.index()].name.as_ref(), b".lrodata" | b".ldata") && outputs[id.index()].size != 0
        });
        let remaining = large.map_or(2, |at| usize::from(outputs[builtins[at].index()].name.as_ref() == b".lrodata"));
        for _ in 0..remaining {
            tail = bald_arithmetic::align_up_pow2(tail, page).wrapping_add(tail & (page - 1));
        }
    }
    let exec = builtins
        .iter()
        .copied()
        .rfind(|id| outputs[id.index()].flags & bald_elf_types::SHF_EXECINSTR != 0 && outputs[id.index()].size != 0);
    DefaultCursor {
        entry: EntryPlan::default(),
        queries: Default::default(),
        exec: Binding { value: exec.map_or(0, end), owner: exec },
        file: Binding { value: file_value, owner: file_owner },
        bss: Binding {
            value: bald_arithmetic::align_up_pow2(file_value, bss.map_or(1, |id| outputs[id.index()].align)),
            owner: bss.filter(|id| outputs[id.index()].size != 0).or(file_owner),
        },
        image: Binding { value: image_value, owner: image_owner },
        tail: Binding { value: tail, owner: image_owner },
    }
}

/// An unmaterialized duplicate description uses its measured body base, while
/// its relative symbols retain the surrounding real output section's identity.
pub fn empty_body(
    (value, mut section): (u64, SymbolSection),
    context: &bald_script_env::SectionRef,
    inputs: &bald_layout_script_state::PassInputs<'_>,
    previous: Option<usize>,
) -> (u64, SymbolSection) {
    use bald_script_env::SectionRef;
    if inputs.layout.sections.default_precedes && !inputs.lld {
        let body = matches!(&section, SymbolSection::BodyDot(reference) | SymbolSection::Section(reference) if reference == context);
        if body {
            section = previous
                .map_or(SymbolSection::Absolute, |index| SymbolSection::BodyDot(SectionRef::Output(index as u32)));
        }
    }
    (value, section)
}

/// GNU's default script evaluates these assignments after the input script's
/// assignments. Preserve earlier values seen by aliases and diagnostics, then
/// replace only the final value and provenance with the built-in definition.
pub fn apply(
    script: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    (arch, page, separate_code): (bald_elf_types::Arch, u64, bool),
    pass: &mut PassResult,
    queries: Option<&bald_script_early::defaults::Queries>,
) {
    if script.lld {
        return;
    }
    let absent = absent_images(script, outputs, order, (arch, page, separate_code), &pass.replayed.empty.listed);
    if !script.default_precedes {
        if absent.is_empty() {
            return;
        }
        let owner = cursor(outputs, order, (arch, page, separate_code)).image.owner;
        for (name, value) in absent {
            if !matches!(name.as_slice(), b"_end" | b"end" | b"__end__" | b"__BSS_END__")
                || script.effective_assignments().any(|a| !a.provide && a.name.as_bytes() == name.as_slice())
            {
                continue;
            }
            pass.symbols.insert(name.clone(), value);
            pass.symbol_sections.insert(
                name,
                owner.map_or(SymbolSection::Absolute, |id| {
                    SymbolSection::Section(bald_script_env::SectionRef::Output(id.index() as u32))
                }),
            );
        }
        return;
    }
    if !bald_script_early::defaults::NAMES.iter().any(|name| pass.symbols.contains_key(*name)) {
        return;
    }
    let fallback;
    let queries = match queries {
        Some(queries) => queries,
        None => {
            fallback = bald_script_early::defaults::Queries::new(script, None, |_| false);
            &fallback
        }
    };
    let mut cursor = cursor(outputs, order, (arch, page, separate_code));
    inserted_image(&mut cursor, script, outputs, order, (arch, page, separate_code));
    if let Some(&value) = absent.get(b"_end".as_slice()) {
        cursor.image.value = value;
    }
    for name in bald_script_early::defaults::NAMES {
        if !pass.symbols.contains_key(name) {
            continue;
        }
        if !script.default_overrides(name) && (queries.explicit(name) || queries.user(name) || queries.input(name)) {
            continue;
        }
        if let Some(slot) = pass.symbols.get_mut(name) {
            let Binding { value, owner } = cursor.binding(name, false).expect("default bound");
            *slot = value;
            let section = owner.map_or(SymbolSection::Absolute, |id| {
                SymbolSection::Section(bald_script_env::SectionRef::Output(id.index() as u32))
            });
            pass.symbol_sections.insert(name.to_vec(), section);
        }
    }
}

/// Inputless INSERT descriptions can have only an evaluated absent-header cursor.
fn absent_images(
    script: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    (arch, page, separate): (bald_elf_types::Arch, u64, bool),
    missing: &rustc_hash::FxHashMap<Vec<u8>, (u64, u64)>,
) -> rustc_hash::FxHashMap<Vec<u8>, u64> {
    let mut replayed = rustc_hash::FxHashMap::default();
    if !script.has_output_addresses() || missing.is_empty() {
        return replayed;
    }
    for (command, output) in script.commands().iter().enumerate().filter_map(|(index, command)| {
        command
            .output()
            .filter(|output| bald_layout_insert_contract::aligned_empty_description(output))
            .map(|output| (index, output))
    }) {
        if let Some(&(address, _)) = missing.get(output.name.as_bytes()) {
            bald_layout_insert_contract::bounds::replay_assignments(
                script,
                outputs,
                order,
                arch,
                (command, address),
                (page, !separate),
                &mut replayed,
            );
        }
    }
    replayed
}

/// Final default bindings must use the same INSERT cursor as global symbols.
/// A removed aligned description still advances dot; replayed `_end` values
/// must not subsequently be reset to the last materialized built-in output.
fn inserted_image(
    cursor: &mut DefaultCursor,
    script: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    (arch, page, separate): (bald_elf_types::Arch, u64, bool),
) {
    if !script.has_output_addresses()
        || !outputs.iter().any(|output| bald_layout_insert_contract::aligned_empty_cursor(script, output))
    {
        return;
    }
    if let Some(bounds) = bald_layout_insert_contract::bounds::evaluate(
        Some(script),
        outputs,
        order,
        arch,
        (cursor.file.value, page, !separate, 1),
    ) {
        cursor.image = Binding { value: bounds.image, owner: bounds.owner(b"_end") };
    }
}

#[cfg(test)]
mod tests;

/// Initial statement cursor with the output format's header reservation.
pub fn starting_dot(inputs: &bald_layout_script_state::PassInputs<'_>) -> anyhow::Result<u64> {
    use anyhow::Context;
    let sections = inputs.layout.sections;
    if !inputs.relocatable && sections.insert().is_some() && sections.regions().is_empty() {
        // INSERT augments the built-in script, whose initial cursor already
        // passed the ELF headers before the first output statement.
        return inputs
            .layout
            .base
            .checked_add(if inputs.layout.headerless { 0 } else { inputs.headers_size })
            .context("INSERT default address overflows");
    }
    inputs
        .layout
        .sections
        .starting_dot(
            inputs.assign_addresses,
            inputs.layout.base,
            inputs.layout.page * u64::from(!inputs.layout.headerless),
        )
        .context("positional default address overflows")
}

/// Built-in assignments following an inserted group's final dot statement.
pub fn insert_bounds(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    arch: bald_elf_types::Arch,
    outputs: &[OutputSection],
    command: usize,
    dot: u64,
    values: &mut rustc_hash::FxHashMap<Vec<u8>, u64>,
) {
    bald_layout_insert_contract::bounds::replay_assignments(
        inputs.layout.sections,
        outputs,
        inputs.layout.order,
        arch,
        (command, dot),
        (inputs.layout.page, !inputs.layout.segments.separate_code),
        values,
    );
}
