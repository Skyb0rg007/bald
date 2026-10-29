//! Inline expansion results and cold GNU script registrations.
use anyhow::{Context, Result};
use bald_error::implementation::integer_context as int_context;
use bald_input_script::ImplicitScript;
use bald_input_script::registration::Pending;
use bald_input_storage::LinkStorage;
use bald_input_types::RawInput;
pub mod opening;
pub mod path;
mod registration;
pub mod registry;
mod search;

/// Common single-object results stay inline; archives and scripts use vectors.
pub enum RawGroup<'link> {
    One(RawInput<'link>, u64),
    Many(Vec<RawInput<'link>>, u64),
    /// The units, object bytes and directives of a script, and the last
    /// rank its entries took.
    Script(Vec<RawInput<'link>>, u64, Vec<ImplicitScript>, u32),
}

impl<'link> RawGroup<'link> {
    pub fn input_target(&self) -> Option<bool> {
        match self {
            Self::Script(_, _, scripts, _) => {
                scripts.iter().filter_map(|s| s.input_target).next_back()
            }
            Self::One(..) | Self::Many(..) => None,
        }
    }

    pub fn search_dirs_redundant(
        &self,
        base: &[std::path::PathBuf],
        earlier: &[(usize, std::path::PathBuf)],
    ) -> bool {
        let Self::Script(_, _, scripts, _) = self else {
            return false;
        };
        scripts
            .first()
            .and_then(|script| script.replay_search_dirs.as_deref())
            .is_some_and(|own| search::redundant(base, earlier, own))
    }

    pub fn observe_memory(&self, memory: &mut Option<bald_script_types::memory::Memory>) {
        if let Self::Script(_, _, scripts, _) = self {
            for script in scripts {
                if let Some(sections) = &script.sections {
                    if let Some(state) = memory {
                        state.observe(sections);
                    } else {
                        *memory = bald_script_types::memory::Memory::capture(Some(sections));
                    }
                }
            }
        }
    }

    pub fn complete(
        &mut self,
        registry: &mut registry::Registry,
        expand: &mut impl FnMut(Pending, u32, &mut u32) -> Result<Self>,
    ) -> Result<()> {
        let mut cursor = self.last_rank();
        let mut inserted = 0;
        for pending in self.pending() {
            let name = pending.registration.as_os_str().as_encoded_bytes().to_vec();
            let at = pending.at + inserted;
            let rank = if pending.mode.grouped {
                pending.mode.rank
            } else {
                cursor = cursor.checked_add(2).context("too many inputs to order")?;
                cursor
            };
            let mut group = expand(pending, rank, &mut cursor)?;
            registry.produced(&name, &group);
            registry.bind(&mut group);
            group.complete(registry, expand)?;
            cursor = cursor.max(group.last_rank());
            inserted += group.len();
            self.insert(at, group, cursor);
        }
        Ok(())
    }
    pub fn place(
        self,
        storage: &'link LinkStorage,
        slot: &mut u32,
        renumber: &mut bald_input_rank::Renumber,
        out: &mut Vec<RawInput<'link>>,
        scripts: &mut Vec<ImplicitScript>,
    ) -> Result<()> {
        let rank = *slot;
        *slot = u32::try_from(out.len()).map_err(|e| int_context(e, "too many expanded inputs"))?;
        let bias = match &self {
            Self::Script(_, _, scripts, _) => scripts
                .first()
                .and_then(|script| script.registration.as_ref())
                .map_or(0, |plan| plan.rank_bias),
            Self::One(..) | Self::Many(..) => 0,
        };
        let shift = if bias == 0 {
            renumber.place(rank, self.last_rank())
        } else {
            renumber.place_prepared(rank, self.last_rank(), bias)
        };
        let group = match shift {
            Some(0) => Some(self),
            Some(shift) => self.shifted(storage, shift),
            None => None,
        };
        group
            .context("too many inputs to order")?
            .push_into(out, scripts);
        Ok(())
    }
    pub fn len(&self) -> usize {
        match self {
            RawGroup::One(_, _) => 1,
            RawGroup::Many(v, _) | RawGroup::Script(v, _, _, _) => v.len(),
        }
    }
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// Layout descriptions are deferred past ordinary inputs in GNU mode;
    /// EXTERN still enters the archive scan at the script's opening position.
    pub fn defer_externs(&mut self, offset: usize, output: &mut Vec<ImplicitScript>) {
        if let Self::Script(_, _, scripts, _) = self {
            for script in scripts.iter_mut().filter(|s| !s.externs.is_empty()) {
                output.push(ImplicitScript {
                    position: script.position,
                    load_position: offset + script.load_position,
                    externs: std::mem::take(&mut script.externs),
                    scan_group: script
                        .scan_group
                        .as_ref()
                        .map(|g| offset + g.start..offset + g.end),
                    ..Default::default()
                });
            }
        }
    }

    pub fn push_into(self, out: &mut Vec<RawInput<'link>>, scripts: &mut Vec<ImplicitScript>) {
        match self {
            RawGroup::One(r, _) => out.push(r),
            RawGroup::Many(v, _) => out.extend(v),
            RawGroup::Script(v, _, mut s, _) => {
                shift_plans(&mut s, out.len());
                out.extend(v);
                scripts.extend(s);
            }
        }
    }

    pub fn pending(&mut self) -> Vec<Pending> {
        let Self::Script(_, _, scripts, _) = self else {
            return Vec::new();
        };
        let mut pending = Vec::new();
        for script in scripts {
            if let Some(plan) = &mut script.registration {
                pending.extend(std::mem::take(&mut plan.literals).into_iter().map(
                    |registration| Pending {
                        explicit: plan.explicit,
                        path: plan.opened.clone().unwrap_or_else(|| registration.clone()),
                        registration,
                        mode: plan.mode,
                        at: plan.at,
                    },
                ));
            }
        }
        pending.sort_by_key(|input| input.at);
        pending
    }
    pub fn producer(
        file: &bald_args_common::ScriptFile,
        input: &bald_args_common::Input<'_>,
        rank: u32,
    ) -> Self {
        let plan = bald_input_script::registration::Plan {
            rank_bias: 0,
            explicit: true,
            inputs: Vec::new(),
            literals: vec![file.registration.clone()],
            opened: Some(file.path.clone()),
            mode: bald_input_script::registration::Mode::input(input, rank),
            at: 0,
        };
        Self::Script(
            Vec::new(),
            0,
            vec![ImplicitScript {
                registration: Some(Box::new(plan)),
                ..Default::default()
            }],
            rank,
        )
    }

    pub fn insert(&mut self, at: usize, group: Self, last: u32) {
        let bytes = group.object_bytes();
        let mut added = Vec::new();
        let mut directives = Vec::new();
        group.push_into(&mut added, &mut directives);
        shift_plans(&mut directives, at);
        let Self::Script(units, object_bytes, scripts, cursor) = self else {
            unreachable!()
        };
        units.splice(at..at, added);
        *object_bytes = object_bytes.saturating_add(bytes);
        scripts.extend(directives);
        *cursor = (*cursor).max(last);
    }

    pub fn object_bytes(&self) -> u64 {
        match self {
            RawGroup::One(_, bytes)
            | RawGroup::Many(_, bytes)
            | RawGroup::Script(_, bytes, _, _) => *bytes,
        }
    }

    /// The last rank a script's entries took; zero for any other input.
    pub fn last_rank(&self) -> u32 {
        match self {
            RawGroup::Script(_, _, _, last) => *last,
            RawGroup::One(..) | RawGroup::Many(..) => 0,
        }
    }

    /// The group with every known rank `shift` later.
    #[cold]
    pub fn shifted(self, storage: &'link LinkStorage, shift: u32) -> Option<Self> {
        let shift_all = |units: Vec<RawInput<'link>>| {
            (units.into_iter())
                .map(|unit| bald_input_rank::shifted(storage, unit, shift))
                .collect::<Option<Vec<_>>>()
        };
        Some(match self {
            RawGroup::One(unit, bytes) => {
                RawGroup::One(bald_input_rank::shifted(storage, unit, shift)?, bytes)
            }
            RawGroup::Many(units, bytes) => RawGroup::Many(shift_all(units)?, bytes),
            RawGroup::Script(units, bytes, scripts, last) => {
                RawGroup::Script(shift_all(units)?, bytes, scripts, last)
            }
        })
    }
}

fn shift_plans(scripts: &mut [ImplicitScript], offset: usize) {
    for script in scripts {
        script.load_position += offset;
        if let Some(end) = &mut script.group_end {
            *end += offset;
        }
        if let Some(group) = &mut script.scan_group {
            group.start += offset;
            group.end += offset;
        }
        if let Some(plan) = &mut script.registration {
            for input in &mut plan.inputs {
                input.units.start += offset;
                input.units.end += offset;
            }
            plan.at += offset;
        }
    }
}

/// Lazy-member removal also remaps cold script-opening boundaries. Ordinary
/// links retain the original dedup path and allocate no additional positions.
pub fn deduplicate(
    lld: bool,
    units: &mut Vec<RawInput<'_>>,
    bytes: u64,
    positions: &mut Vec<u32>,
    scripts: &mut [ImplicitScript],
) -> u64 {
    let duplicate_dsos = bald_input_dedup::duplicate_dsos(units, lld);
    if (bytes < 256 << 20 && duplicate_dsos.is_empty()) || scripts.is_empty() {
        bald_input_dedup::remove_indices(units, positions, &duplicate_dsos);
        return bald_input_dedup::repeated_members_positioned(units, bytes, positions);
    }
    let original = positions.len();
    for script in scripts.iter() {
        positions
            .push(u32::try_from(script.load_position).expect("script opening fits input count"));
        if let Some(end) = script.group_end {
            positions.push(u32::try_from(end).expect("group end fits input count"));
        }
        if let Some(group) = &script.scan_group {
            positions.push(u32::try_from(group.start).expect("group start fits input count"));
            positions.push(u32::try_from(group.end).expect("group end fits input count"));
        }
        positions.extend(script.provide_positions.iter().map(|&(_, at)| {
            u32::try_from(script.load_position + at).expect("provider position fits input count")
        }));
    }
    bald_input_dedup::remove_indices(units, positions, &duplicate_dsos);
    let removed = bald_input_dedup::repeated_members_positioned(units, bytes, positions);
    let mut mapped = positions.drain(original..);
    for script in scripts {
        script.load_position = mapped.next().unwrap() as usize;
        if let Some(end) = &mut script.group_end {
            *end = mapped.next().unwrap() as usize;
        }
        if let Some(group) = &mut script.scan_group {
            group.start = mapped.next().unwrap() as usize;
            group.end = mapped.next().unwrap() as usize;
        }
        for (_, at) in &mut script.provide_positions {
            *at = (mapped.next().unwrap() as usize) - script.load_position;
        }
    }
    removed
}
