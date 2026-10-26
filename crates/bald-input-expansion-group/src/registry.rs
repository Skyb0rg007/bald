use crate::RawGroup;
use crate::registration::key;
use bald_args_common::{Input, InputKind};
use bald_script_sections::{Command, SecCommand};
use std::collections::BTreeMap;
use std::sync::Arc;

type Sources = BTreeMap<Vec<u8>, Vec<(usize, usize)>>;
pub struct Registry {
    sources: Sources,
}
impl Registry {
    /// Ordinary links never build a registry. Every raw INPUT registration is
    /// known before opening producers, including registrations in later scripts.
    pub fn new(groups: &mut [anyhow::Result<RawGroup<'_>>], argv: &[Input<'_>]) -> Option<Self> {
        if !groups.iter().any(|group| matches!(group, Ok(RawGroup::Script(_, _, scripts, _))
            if scripts.iter().any(|script| script.registration.as_ref().is_some_and(|plan| !plan.literals.is_empty())))) {
            return None;
        }
        let mut registry = Self {
            sources: BTreeMap::new(),
        };
        for (input, group) in argv.iter().zip(groups.iter()) {
            let name = match &input.kind {
                InputKind::File(path) => path.as_bytes(),
                InputKind::NativeFile(path) => path.as_os_str().as_encoded_bytes(),
                _ => continue,
            };
            if let Ok(group) = group {
                registry.produced(name, group);
            }
        }
        for group in groups.iter_mut().flatten() {
            registry.collect(group);
        }
        for group in groups.iter_mut().flatten() {
            registry.filter(group);
        }
        Some(registry)
    }
    fn collect(&mut self, group: &mut RawGroup<'_>) {
        if let RawGroup::Script(units, _, scripts, _) = group {
            for script in scripts {
                if let Some(plan) = &mut script.registration {
                    for input in plan.inputs.drain(..) {
                        self.sources
                            .entry(input.path.as_os_str().as_encoded_bytes().to_vec())
                            .or_default()
                            .extend(units[input.units].iter().filter_map(key));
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
    }
    pub fn finish(self, groups: &mut [anyhow::Result<RawGroup<'_>>]) {
        let sources: BTreeMap<_, Arc<[_]>> = self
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
                        for command in &mut sections.commands {
                            let mut bind = |spec: &mut bald_script_sections::InputSpec| {
                                if let Some(ids) = spec
                                    .file
                                    .named_file_bytes()
                                    .and_then(|name| sources.get(name))
                                {
                                    spec.file.bind_registration(ids.clone());
                                }
                            };
                            match command {
                                Command::Discard(specs) => specs.iter_mut().for_each(&mut bind),
                                Command::Output(output) => {
                                    output.body.iter_mut().for_each(|item| {
                                        if let SecCommand::Input(spec) = item {
                                            bind(spec);
                                        }
                                    })
                                }
                                _ => {}
                            }
                        }
                    }
                }
            }
        }
    }
}
