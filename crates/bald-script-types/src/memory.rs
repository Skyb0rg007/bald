//! A canonical MEMORY namespace passed between separately opened scripts.
use bald_script_decls::MemoryRegion;
use bald_script_name::Name;
use bald_script_sections::Sections;

#[derive(Clone, Default)]
pub struct Memory {
    pub regions: Vec<MemoryRegion>,
    pub aliases: Vec<(Name, Name)>,
    pub inherited_regions: Vec<Name>,
    pub inherited_aliases: Vec<Name>,
}
impl Memory {
    pub fn capture(sections: Option<&Sections>) -> Option<Self> {
        sections
            .filter(|s| !s.regions().is_empty() || !s.aliases().is_empty())
            .map(|s| Self {
                regions: s.regions().to_vec(),
                aliases: s.aliases().to_vec(),
                ..Self::default()
            })
    }
    /// Keep only input-owned names before replaying the explicit source history.
    pub fn without_declarations(&self, previous: Option<&Memory>) -> Self {
        let mut memory = self.clone();
        if let Some(previous) = previous {
            memory.regions.retain(|region| {
                previous.inherited_regions.contains(&region.name)
                    || !previous.regions.iter().any(|r| r.name == region.name)
            });
            memory.aliases.retain(|(alias, _)| {
                previous.inherited_aliases.contains(alias)
                    || !previous.aliases.iter().any(|(a, _)| a == alias)
            });
        }
        memory
    }
    /// Parsers already enforce redeclaration policy. Later snapshots are authoritative.
    pub fn observe(&mut self, sections: &Sections) {
        for region in sections.regions() {
            if let Some(existing) = self.regions.iter_mut().find(|r| r.name == region.name) {
                *existing = region.clone();
            } else {
                self.regions.push(region.clone());
            }
        }
        for (alias, target) in sections.aliases() {
            if let Some((_, existing)) = self.aliases.iter_mut().find(|(a, _)| a == alias) {
                *existing = target.clone();
            } else {
                self.aliases.push((alias.clone(), target.clone()));
            }
        }
    }
}

/// GNU explicit scripts are read before inputs; LLD retains their input positions.
#[derive(Clone, Default)]
pub struct Order {
    pub initial: Option<Memory>,
    pub events: Vec<(usize, Memory)>,
}
impl Order {
    pub fn advance(
        &self,
        cursor: &mut usize,
        position: usize,
        memory: &mut Option<Memory>,
    ) -> Result<(), String> {
        while let Some((at, event)) = self.events.get(*cursor).filter(|(at, _)| *at <= position) {
            let _ = at;
            if let Some(memory) = memory {
                let previous = cursor.checked_sub(1).map(|i| &self.events[i].1);
                for region in &event.regions {
                    if !event.inherited_regions.contains(&region.name)
                        && !previous
                            .is_some_and(|p| p.regions.iter().any(|r| r.name == region.name))
                        && memory.regions.iter().any(|r| r.name == region.name)
                    {
                        return Err(format!("memory region `{}` already defined", region.name));
                    }
                }
                for (alias, _) in &event.aliases {
                    if !event.inherited_aliases.contains(alias)
                        && !previous.is_some_and(|p| p.aliases.iter().any(|(a, _)| a == alias))
                        && (memory.aliases.iter().any(|(a, _)| a == alias)
                            || memory.regions.iter().any(|r| r.name == *alias))
                    {
                        return Err(format!(
                            "REGION_ALIAS: redefinition of memory region `{alias}`"
                        ));
                    }
                }
                // Existing positional declarations stay authoritative for names not in this event.
                for region in &event.regions {
                    if !memory.regions.iter().any(|r| r.name == region.name) {
                        memory.regions.push(region.clone());
                    }
                }
                for alias in &event.aliases {
                    if !memory.aliases.iter().any(|(a, _)| a == &alias.0) {
                        memory.aliases.push(alias.clone());
                    }
                }
            } else {
                *memory = Some(event.clone());
            }
            *cursor += 1;
        }
        Ok(())
    }
}
