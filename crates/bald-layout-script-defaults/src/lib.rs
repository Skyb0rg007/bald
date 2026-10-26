//! GNU built-in ELF script cursors and symbol bindings.
pub mod provide;
use bald_layout_merge_types::{OutputSection, OutputSectionId};
use bald_layout_script_state::PassResult;
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::Sections;

/// A built-in cursor keeps its section owner even when alignment moves its value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Binding {
    pub value: u64,
    pub owner: Option<OutputSectionId>,
}
/// Values observed before appended positional commands and after relaxation.
pub struct DefaultCursor {
    pub exec: Binding,
    pub file: Binding,
    pub bss: Binding,
    pub image: Binding,
    pub tail: Binding,
}
impl DefaultCursor {
    /// Enter appended commands with the cursor and owner from the built-in walk.
    pub fn enter(
        &self,
        event: bald_layout_script_state::Event,
        script: &Sections,
        dots: &mut bald_layout_script_state::DotSections,
        pending: &mut bool,
    ) -> Option<u64> {
        use bald_script_sections::Command;
        if !*pending {
            return None;
        }
        let index = match event {
            bald_layout_script_state::Event::Command(index)
            | bald_layout_script_state::Event::Section(_, Some(index)) => index,
            _ => return None,
        };
        let has_output = script
            .commands
            .iter()
            .any(|c| matches!(c, Command::Output(_)));
        if !has_output {
            *pending = false;
            return Some(0);
        }
        dots.previous = self.tail.owner.map(OutputSectionId::index);
        Some(match &script.commands[index] {
            Command::Output(output) => {
                let leading = script.commands[..index]
                    .iter()
                    .any(|c| !matches!(c, Command::Output(_)));
                // Input-only duplicates disappear before address evaluation.
                // Their unobserved cursor cannot seed a later explicit address.
                *pending = output.addr.is_none()
                    && !matches!(event, bald_layout_script_state::Event::Section(..))
                    && output
                        .body
                        .iter()
                        .all(|c| matches!(c, bald_script_sections::SecCommand::Input(_)));
                if leading || output.addr.is_some() {
                    0
                } else {
                    self.tail.value
                }
            }
            Command::Assign(a) if a.is_dot() => {
                *pending = false;
                0
            }
            _ => self.image.value,
        })
    }
}
/// Compute a pass's built-in cursor without extending the shared pass state.
pub fn for_pass(
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[OutputSection],
    arch: bald_elf_types::Arch,
) -> Option<DefaultCursor> {
    if inputs.relocatable {
        return None;
    }
    let layout = &inputs.layout;
    positional(
        layout.sections,
        outputs,
        layout.order,
        (arch, layout.page, layout.separate_code),
    )
}
/// Only GNU implicit scripts run after the built-in script.
pub fn positional(
    script: &Sections,
    outputs: &[OutputSection],
    order: &[OutputSectionId],
    options: (bald_elf_types::Arch, u64, bool),
) -> Option<DefaultCursor> {
    (script.default_precedes && !script.lld).then(|| cursor(outputs, order, options))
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
    let mut file = builtins
        .iter()
        .copied()
        .filter(|id| !outputs[id.index()].is_nobits());
    let has_data = file.clone().any(|id| {
        outputs[id.index()].size != 0 && outputs[id.index()].flags & bald_elf_types::SHF_WRITE != 0
    });
    let mut file_value = file.clone().map(end).next_back().unwrap_or(0);
    let mut file_owner = file.rfind(|id| outputs[id.index()].size != 0);
    let bss = builtins
        .iter()
        .copied()
        .find(|id| outputs[id.index()].name.as_ref() == b".bss");
    if !has_data {
        // DATA_SEGMENT_ALIGN still advances dot when .data has no inputs.
        // With separate code the RO/RW boundary starts a fresh page; without
        // it the shared file page retains the read-only end's page offset.
        file_value =
            bald_arithmetic::align_up_pow2(file_value, page).wrapping_add(if separate_code {
                0
            } else {
                file_value & (page - 1)
            });
        file_owner = bss
            .filter(|id| outputs[id.index()].size != 0)
            .or(file_owner);
    }
    let image_value = bald_arithmetic::align_up_pow2(
        builtins
            .last()
            .copied()
            .map(end)
            .unwrap_or(0)
            .max(file_value),
        arch.word_size(),
    );
    let image_owner = builtins
        .iter()
        .copied()
        .rfind(|id| outputs[id.index()].size != 0);
    let mut tail = image_value;
    if arch == bald_elf_types::Arch::X86_64 {
        // An empty output's explicit address participates in the early sizing
        // walk, although relaxation later removes it from the final bounds.
        let large = builtins.iter().rposition(|id| {
            matches!(outputs[id.index()].name.as_ref(), b".lrodata" | b".ldata")
                && outputs[id.index()].size != 0
        });
        let remaining = large.map_or(2, |at| {
            usize::from(outputs[builtins[at].index()].name.as_ref() == b".lrodata")
        });
        for _ in 0..remaining {
            tail = bald_arithmetic::align_up_pow2(tail, page).wrapping_add(tail & (page - 1));
        }
    }
    let exec = builtins.iter().copied().rfind(|id| {
        outputs[id.index()].flags & bald_elf_types::SHF_EXECINSTR != 0
            && outputs[id.index()].size != 0
    });
    DefaultCursor {
        exec: Binding {
            value: exec.map_or(0, end),
            owner: exec,
        },
        file: Binding {
            value: file_value,
            owner: file_owner,
        },
        bss: Binding {
            value: bald_arithmetic::align_up_pow2(
                file_value,
                bss.map_or(1, |id| outputs[id.index()].align),
            ),
            owner: bss
                .filter(|id| outputs[id.index()].size != 0)
                .or(file_owner),
        },
        image: Binding {
            value: image_value,
            owner: image_owner,
        },
        tail: Binding {
            value: tail,
            owner: image_owner,
        },
    }
}

/// An unmaterialized duplicate description uses its measured body base, while
/// its relative symbols belong to the preceding real allocated section.
pub fn empty_body(
    (mut value, mut section): (u64, SymbolSection),
    (context, dot): (&bald_script_expr::SectionRef, u64),
    inputs: &bald_layout_script_state::PassInputs<'_>,
    outputs: &[OutputSection],
    previous: Option<usize>,
) -> (u64, SymbolSection) {
    use bald_script_expr::SectionRef;
    if inputs.layout.sections.default_precedes && !inputs.lld {
        let body = matches!(&section, SymbolSection::BodyDot(reference) | SymbolSection::Section(reference) if reference == context);
        if body {
            if let (SymbolSection::Section(_), SectionRef::Name(name)) = (&section, context) {
                let base = outputs
                    .iter()
                    .find(|o| o.name.as_ref() == name.as_bytes())
                    .map_or(dot, |o| o.addr);
                value = value.wrapping_add(dot.wrapping_sub(base));
            }
            section = previous.map_or(SymbolSection::Absolute, |index| {
                SymbolSection::BodyDot(SectionRef::Output(index as u32))
            });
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
) {
    if !script.default_overrides(b"_end") {
        return;
    }
    let cursor = cursor(outputs, order, (arch, page, separate_code));
    for name in [
        b"_end".as_slice(),
        b"_edata",
        b"__bss_start",
        b"end",
        b"edata",
        b"_etext",
        b"etext",
        b"__etext",
    ] {
        if !script.default_overrides(name) && provide::explicit(script, name) {
            continue;
        }
        if let Some(slot) = pass.symbols.get_mut(name) {
            let Binding { value, owner } = cursor.binding(name, false).expect("default bound");
            *slot = value;
            let section = owner.map_or(SymbolSection::Absolute, |id| {
                SymbolSection::Section(bald_script_expr::SectionRef::Output(id.index() as u32))
            });
            pass.symbol_sections.insert(name.to_vec(), section);
        }
    }
}

#[cfg(test)]
mod tests;
