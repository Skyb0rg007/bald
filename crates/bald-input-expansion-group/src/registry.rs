use crate::RawGroup;
use crate::registration::key;
use bald_args_common::{Input, InputKind};
use bald_input_script::registration::{Bindings, bind_sections};
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;

type Sources = BTreeMap<Vec<u8>, Vec<(usize, usize)>>;
pub struct Registry {
    sources: Sources,
}
impl Registry {
    /// Plain links never build this table. Positional literals share all parsed
    /// INPUT registrations; explicit producers see positional scripts already
    /// reached at their statement position, plus every argv/explicit input.
    pub fn new(groups: &mut [anyhow::Result<RawGroup<'_>>], argv: &[Input<'_>]) -> Option<Self> {
        if !argv.iter().any(|input| matches!(&input.kind, InputKind::ScriptFile(file) if file.literal))
            && !groups.iter().any(|group| matches!(group, Ok(RawGroup::Script(_, _, scripts, _))
            if scripts.iter().any(|script| script.registration.as_ref().is_some_and(|plan| !plan.literals.is_empty())))) {
            return None;
        }
        let mut registry = Self {
            sources: BTreeMap::new(),
        };
        let mut known = BTreeSet::new();
        for (input, group) in argv.iter().zip(groups.iter()) {
            let (name, producer) = match &input.kind {
                InputKind::File(path) => (path.as_bytes(), false),
                InputKind::NativeFile(path) => (path.as_os_str().as_encoded_bytes(), false),
                InputKind::ScriptFile(file) => (
                    file.registration.as_os_str().as_encoded_bytes(),
                    file.producer,
                ),
                InputKind::Lib(_) | InputKind::Framework(_) => continue,
            };
            if producer {
                registry.sources.entry(name.to_vec()).or_default();
            } else {
                known.insert(name.to_vec());
                if let Ok(group) = group {
                    registry.produced(name, group);
                }
            }
        }
        for group in groups.iter_mut().flatten() {
            registry.collect(group);
            if let RawGroup::Script(_, _, scripts, _) = group {
                for script in scripts {
                    if let Some(plan) = &script.registration
                        && plan.explicit
                    {
                        known.extend(
                            plan.inputs
                                .iter()
                                .map(|input| input.path.as_os_str().as_encoded_bytes().to_vec()),
                        );
                    }
                }
            }
        }
        for (input, group) in argv.iter().zip(groups.iter_mut()) {
            let Ok(group) = group else {
                continue;
            };
            if let InputKind::ScriptFile(file) = &input.kind
                && file.producer
            {
                let name = file.registration.as_os_str().as_encoded_bytes();
                if !known.insert(name.to_vec())
                    && let RawGroup::Script(_, _, scripts, _) = group
                {
                    for script in scripts {
                        if let Some(plan) = &mut script.registration {
                            plan.literals.clear();
                        }
                    }
                }
            } else {
                registry.filter(group);
            }
            if let RawGroup::Script(_, _, scripts, _) = group {
                for script in scripts {
                    if let Some(plan) = &mut script.registration {
                        known.extend(
                            plan.inputs
                                .drain(..)
                                .map(|input| input.path.as_os_str().as_encoded_bytes().to_vec()),
                        );
                    }
                }
            }
        }
        Some(registry)
    }
    fn collect(&mut self, group: &RawGroup<'_>) {
        if let RawGroup::Script(units, _, scripts, _) = group {
            for script in scripts {
                if let Some(plan) = &script.registration {
                    for input in &plan.inputs {
                        self.sources
                            .entry(input.path.as_os_str().as_encoded_bytes().to_vec())
                            .or_default()
                            .extend(units[input.units.clone()].iter().filter_map(key));
                    }
                }
            }
        }
    }
    fn filter(&mut self, group: &mut RawGroup<'_>) {
        if let RawGroup::Script(_, _, scripts, _) = group {
            for script in scripts {
                if let Some(plan) = &mut script.registration {
                    plan.literals.retain(|path| {
                        if self
                            .sources
                            .contains_key(path.as_os_str().as_encoded_bytes())
                        {
                            return false;
                        }
                        self.sources
                            .insert(path.as_os_str().as_encoded_bytes().to_vec(), Vec::new());
                        true
                    });
                }
            }
        }
    }
    pub fn produced(&mut self, name: &[u8], group: &RawGroup<'_>) {
        let sources = self.sources.entry(name.to_vec()).or_default();
        match group {
            RawGroup::One(unit, _) => sources.extend(key(unit)),
            RawGroup::Many(units, _) => sources.extend(units.iter().filter_map(key)),
            RawGroup::Script(..) => {}
        }
    }
    pub fn bind(&mut self, group: &mut RawGroup<'_>) {
        self.collect(group);
        self.filter(group);
        if let RawGroup::Script(_, _, scripts, _) = group {
            for script in scripts {
                if let Some(plan) = &mut script.registration {
                    plan.inputs.clear();
                }
            }
        }
    }
    pub fn finish(self, groups: &mut [anyhow::Result<RawGroup<'_>>]) -> Bindings {
        let sources: Bindings = self
            .sources
            .into_iter()
            .map(|(name, mut ids)| {
                ids.sort_unstable();
                ids.dedup();
                (name, Arc::from(ids))
            })
            .collect();
        for group in groups.iter_mut().flatten() {
            if let RawGroup::Script(_, _, scripts, _) = group {
                for script in scripts {
                    if let Some(sections) = &mut script.sections {
                        bind_sections(sections, &sources);
                    }
                }
            }
        }
        sources
    }
}
