//! Bind positional GNU providers to the final command identities without adding
//! provenance to every assignment or changing the ordinary input records.
use crate::{CliScriptOrder, ImplicitScript, PositionalDefault, PositionalProvide, ProvidePhase};
use anyhow::{Result, ensure};
use bald_script_expr::{Assign, AssignId, Expr};
use bald_script_sections::{Command, SecCommand, Sections};

#[derive(Default)]
pub struct Capture {
    layouts: Vec<(usize, PositionalProvide)>,
    pending: Vec<(usize, PositionalProvide)>,
    pending_base: usize,
    defaults: Vec<PositionalDefault>,
    pending_defaults: Vec<PositionalDefault>,
    pending_command_base: usize,
}

fn assignments(sections: &Sections) -> impl Iterator<Item = &Assign> {
    sections.commands().iter().flat_map(|command| {
        let (top, body): (Option<&Assign>, &[SecCommand]) = match command {
            Command::Assign(assign) => (Some(assign), &[]),
            Command::Output(output) => (None, &output.body),
            Command::Discard(_) | Command::Assert(..) => (None, &[]),
        };
        top.into_iter()
            .chain(body.iter().filter_map(|command| match command {
                SecCommand::Assign(assign) => Some(assign),
                SecCommand::Input(_) | SecCommand::Data(_) | SecCommand::Fill(_) => None,
            }))
    })
}

fn fact(assign: &Assign, position: usize, phase: ProvidePhase) -> PositionalProvide {
    PositionalProvide {
        name: assign.name.as_bytes().to_vec(),
        position,
        assignment: AssignId::from_u32(0),
        phase,
    }
}

fn position(source: &ImplicitScript, assignment: AssignId) -> usize {
    let offset = source
        .provide_positions
        .binary_search_by_key(&assignment, |(id, _)| *id)
        .map_or(0, |index| source.provide_positions[index].1);
    source
        .group_end
        .unwrap_or(0)
        .max(source.load_position + offset)
}

/// The GNU ld symbols that name a layout boundary of the image.
pub fn bound(name: &[u8]) -> bool {
    matches!(
        name,
        b"_end"
            | b"end"
            | b"_edata"
            | b"edata"
            | b"__bss_start"
            | b"_etext"
            | b"etext"
            | b"__etext"
    )
}
fn opening(
    names: impl Iterator<Item = Vec<u8>>,
    command: usize,
    phase: ProvidePhase,
    records: &mut Vec<PositionalDefault>,
) {
    let mut seen = Vec::new();
    for name in names.filter(|name| bound(name)) {
        if !seen.contains(&name) {
            seen.push(name.clone());
            records.push(PositionalDefault {
                name,
                command,
                phase,
            });
        }
    }
}

impl Capture {
    pub fn layout(
        &mut self,
        previous: Option<&Sections>,
        synthetic: bool,
        layout: &Sections,
        source: &ImplicitScript,
    ) {
        let position = source.load_position;
        let command = if synthetic {
            0
        } else {
            previous.map_or(0, |s| s.commands().len())
        };
        opening(
            layout
                .refs(|expr, found| {
                    if !matches!(expr, Expr::Num(_) | Expr::Dot) {
                        expr.value_refs(found);
                    }
                })
                .into_iter()
                .map(<[u8]>::to_vec)
                .chain(
                    assignments(layout)
                        .filter(|a| a.provide)
                        .map(|a| a.name.as_bytes().to_vec()),
                ),
            command,
            ProvidePhase::AfterDefault,
            &mut self.defaults,
        );
        let mut base = None;
        for (ordinal, assign) in assignments(layout).enumerate().filter(|(_, a)| a.provide) {
            let first = *base.get_or_insert_with(|| {
                if synthetic {
                    0
                } else {
                    previous.map_or(0, |s| assignments(s).count())
                }
            });
            self.layouts.push((
                first + ordinal,
                fact(assign, position, ProvidePhase::AfterDefault),
            ));
        }
    }

    pub fn pending(&mut self, first: usize, source: &ImplicitScript) {
        let pending = &source.assignments;
        if pending
            .iter()
            .all(|assign| !assign.provide && matches!(assign.expr, Expr::Num(_) | Expr::Dot))
        {
            return;
        }
        let mut refs = Vec::new();
        for assign in pending {
            if !matches!(assign.expr, Expr::Num(_) | Expr::Dot) {
                assign.expr.value_refs(&mut refs);
            }
        }
        opening(
            refs.into_iter().map(<[u8]>::to_vec).chain(
                pending
                    .iter()
                    .filter(|a| a.provide)
                    .map(|a| a.name.as_bytes().to_vec()),
            ),
            first,
            source.opening_phase,
            &mut self.pending_defaults,
        );
        self.pending
            .extend(pending.iter().enumerate().filter(|(_, a)| a.provide).map(
                |(ordinal, assign)| {
                    (
                        first + ordinal,
                        fact(assign, position(source, assign.id), source.opening_phase),
                    )
                },
            ));
    }

    pub fn before_append(&mut self, sections: Option<&Sections>) {
        if !self.pending.is_empty() || !self.pending_defaults.is_empty() {
            self.pending_base = sections.map_or(0, |s| assignments(s).count());
            self.pending_command_base = sections.map_or(0, |s| s.commands().len());
        }
    }

    pub fn finish(
        self,
        sections: Option<&Sections>,
        slot: &mut Option<Box<CliScriptOrder>>,
    ) -> Result<()> {
        if self.layouts.is_empty()
            && self.pending.is_empty()
            && self.defaults.is_empty()
            && self.pending_defaults.is_empty()
        {
            return Ok(());
        }
        let mut records: Vec<_> = self
            .layouts
            .into_iter()
            .chain(
                self.pending
                    .into_iter()
                    .map(|(ordinal, fact)| (self.pending_base + ordinal, fact)),
            )
            .collect();
        records.sort_unstable_by_key(|(ordinal, _)| *ordinal);
        let mut records = records.into_iter().peekable();
        let sections =
            sections.ok_or_else(|| anyhow::anyhow!("positional providers have no script"))?;
        let order = slot.get_or_insert_default();
        order.gnu_defaults.extend(self.defaults.into_iter().chain(
            self.pending_defaults.into_iter().map(|mut default| {
                default.command += self.pending_command_base;
                default
            }),
        ));
        order.gnu_defaults.sort_by_key(|default| default.command);
        let output = &mut order.gnu_provides;
        for (ordinal, assign) in assignments(sections).enumerate() {
            // CLI assignments can be inserted before a captured provider.
            // They preserve provider order but shift its final ordinal.
            if records.peek().is_some_and(|(at, fact)| {
                *at <= ordinal && assign.provide && assign.name.as_bytes() == fact.name
            }) {
                let (_, mut record) = records.next().unwrap();
                record.assignment = assign.id;
                output.push(record);
            }
        }
        ensure!(
            records.next().is_none(),
            "positional provider missing from final script"
        );
        Ok(())
    }
}
