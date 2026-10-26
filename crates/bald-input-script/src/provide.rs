//! Bind positional GNU providers to the final command identities without adding
//! provenance to every assignment or changing the ordinary input records.
use crate::{CliScriptOrder, PositionalProvide, ProvidePhase};
use anyhow::{Result, ensure};
use bald_script_expr::{Assign, AssignId};
use bald_script_sections::{Command, SecCommand, Sections};

#[derive(Default)]
pub struct Capture {
    layouts: Vec<(usize, PositionalProvide)>,
    pending: Vec<(usize, PositionalProvide)>,
    pending_base: usize,
}

fn assignments(sections: &Sections) -> impl Iterator<Item = &Assign> {
    sections.commands.iter().flat_map(|command| {
        let (top, body): (Option<&Assign>, &[SecCommand]) = match command {
            Command::Assign(assign) => (Some(assign), &[]),
            Command::Output(output) => (None, &output.body),
            Command::Discard(_) | Command::Assert(..) => (None, &[]),
        };
        top.into_iter()
            .chain(body.iter().filter_map(|command| match command {
                SecCommand::Assign(assign) => Some(assign),
                _ => None,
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

impl Capture {
    pub fn layout(
        &mut self,
        previous: Option<&Sections>,
        synthetic: bool,
        layout: &Sections,
        position: usize,
    ) {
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

    pub fn pending(&mut self, first: usize, pending: &[Assign], position: usize) {
        self.pending
            .extend(pending.iter().enumerate().filter(|(_, a)| a.provide).map(
                |(ordinal, assign)| {
                    (
                        first + ordinal,
                        fact(assign, position, ProvidePhase::BeforeDefault),
                    )
                },
            ));
    }

    pub fn before_append(&mut self, sections: Option<&Sections>) {
        if !self.pending.is_empty() {
            self.pending_base = sections.map_or(0, |s| assignments(s).count());
        }
    }

    pub fn finish(
        self,
        sections: Option<&Sections>,
        slot: &mut Option<Box<CliScriptOrder>>,
    ) -> Result<()> {
        if self.layouts.is_empty() && self.pending.is_empty() {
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
        let output = &mut slot.get_or_insert_default().gnu_provides;
        for (ordinal, assign) in assignments(sections).enumerate() {
            if records.peek().is_some_and(|(at, _)| *at == ordinal) {
                let (_, mut record) = records.next().unwrap();
                ensure!(
                    assign.provide && assign.name.as_bytes() == record.name,
                    "positional provider identity changed during script assembly"
                );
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
