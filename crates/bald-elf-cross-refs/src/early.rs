//! LLD checks cross references after addSymbol, before assignAddresses.
//! Its dot still belongs to the anonymous aether section. Re-evaluate only
//! diagnostic ownership in that typed phase; final values/symtab stay intact.
use crate::OwnerInputs;
use anyhow::Result;
use bald_layout_merge_types::OutputSection;
use bald_layout_script_state::ScriptSymbols;
use bald_resolve_types::{CrossRefOwners, CrossRefTarget, Definition, Resolution, SCRIPT_ABSOLUTE};
use bald_script_env::{BaseEnv, SectionRef, SymbolOrigin};
use bald_script_expr::eval::SymbolSection;
use bald_script_sections::{Command, Sections};
use bald_script_symbol_types::snapshots::Region;
use rustc_hash::{FxHashMap, FxHashSet};
use std::cell::OnceCell;

type Values = FxHashMap<Vec<u8>, (u64, SymbolSection)>;

pub(super) fn sections<'link>(
    script: &Sections,
    final_symbols: ScriptSymbols<'_>,
    input: &OwnerInputs<'_, 'link>,
    resolution: &Resolution<'link>,
    owners: &CrossRefOwners,
) -> Result<FxHashMap<Vec<u8>, SymbolSection>> {
    let assignments: Vec<_> = script
        .effective_assignments()
        .filter(|assignment| {
            final_symbols
                .values
                .contains_key(assignment.name.as_bytes())
        })
        .collect();
    // declareSymbol gives every effective script name an absolute zero
    // placeholder. A forward read sees that placeholder, not its final value.
    let mut values: Values = assignments
        .iter()
        .map(|assignment| {
            (
                assignment.name.as_bytes().to_vec(),
                (0, SymbolSection::Absolute),
            )
        })
        .collect();
    let mut assigned = FxHashSet::default();
    let output_index = OutputIndex {
        script,
        outputs: input.sections,
        entries: OnceCell::new(),
    };
    let source = Source {
        input,
        resolution,
        common_offsets: std::cell::OnceCell::new(),
        owners,
    };
    let regions = if script.regions().is_empty() {
        Vec::new()
    } else {
        let regions = bald_script_memory::evaluate_defined(
            script,
            input.page,
            &|name| {
                source
                    .lookup(name, 0)
                    .and_then(|(value, section)| section.is_none().then_some(value))
            },
            &|name| {
                source
                    .lookup(name, 0)
                    .is_some_and(|(_, section)| section != Some(SectionRef::Undefined))
            },
        )?;
        script
            .regions()
            .iter()
            .zip(regions)
            .map(|(region, (origin, length))| Region {
                name: region.name.clone(),
                origin,
                length,
                cursor: origin,
            })
            .collect()
    };
    for assignment in assignments {
        let env = Phase {
            script,
            source: &source,
            values: &values,
            assigned: &assigned,
            outputs: input.sections,
            output_index: &output_index,
            regions: &regions,
            page: input.page,
            headers: input.header_size,
        };
        let (value, section) =
            bald_script_expr::eval::eval_in_section(&assignment.expr, &env, None)?;
        assigned.insert(assignment.name.as_bytes().to_vec());
        values.insert(assignment.name.as_bytes().to_vec(), (value, section));
    }
    Ok(values
        .into_iter()
        .map(|(name, (_, section))| (name, section))
        .collect())
}

struct Phase<'a, 'script, 'link> {
    script: &'a Sections,
    source: &'a Source<'a, 'link>,
    values: &'a Values,
    assigned: &'a FxHashSet<Vec<u8>>,
    outputs: &'a [OutputSection],
    output_index: &'a OutputIndex<'script>,
    regions: &'a [Region],
    page: u64,
    headers: u64,
}

/// Alias-only checks need no section-name index. Section queries share a lazy
/// index so scripts with many ADDR leaves still have linear construction cost.
struct OutputIndex<'a> {
    script: &'a Sections,
    outputs: &'a [OutputSection],
    entries: OnceCell<FxHashMap<&'a [u8], Option<u32>>>,
}

impl OutputIndex<'_> {
    fn get(&self) -> &FxHashMap<&[u8], Option<u32>> {
        self.entries.get_or_init(|| {
            let mut index: FxHashMap<_, _> = self
                .script
                .commands()
                .iter()
                .filter_map(|command| {
                    if let Command::Output(output) = command {
                        Some((output.name.as_bytes(), None))
                    } else {
                        None
                    }
                })
                .collect();
            for (at, output) in self.outputs.iter().enumerate() {
                if output.script_name_primary {
                    index.insert(output.name.as_ref(), Some(at as u32));
                }
            }
            index
        })
    }
}

impl BaseEnv for Phase<'_, '_, '_> {
    fn lld(&self) -> bool {
        true
    }
    fn dot(&self) -> u64 {
        0
    }
    fn dot_section(&self) -> Option<SectionRef> {
        // A typed non-output base preserves dot arithmetic without claiming
        // any section by its numeric value or the final symbol's ELF index.
        Some(SectionRef::Undefined)
    }
    fn dot_provenance(&self) -> (Option<SectionRef>, bool) {
        (self.dot_section(), true)
    }
    fn symbol(&self, name: &[u8]) -> Option<u64> {
        self.values
            .get(name)
            .map(|(value, _)| *value)
            .or_else(|| self.source.lookup(name, 0).map(|(value, _)| value))
    }
    fn symbol_section(&self, name: &[u8]) -> Option<SectionRef> {
        self.symbol_provenance(name).0
    }
    fn symbol_provenance(&self, name: &[u8]) -> (Option<SectionRef>, SymbolOrigin) {
        if let Some((_, section)) = self.values.get(name) {
            return match section {
                SymbolSection::Section(section) => (Some(section.clone()), SymbolOrigin::Ordinary),
                SymbolSection::Input(section) => (Some(section.clone()), SymbolOrigin::Input),
                SymbolSection::DotIn(section) => (Some(section.clone()), SymbolOrigin::Offset),
                SymbolSection::BodyDot(section) => (Some(section.clone()), SymbolOrigin::Dot),
                SymbolSection::Dot => (Some(SectionRef::Undefined), SymbolOrigin::Offset),
                SymbolSection::Absolute => (None, SymbolOrigin::Ordinary),
            };
        }
        (
            self.source.lookup(name, 0).and_then(|(_, section)| section),
            SymbolOrigin::Input,
        )
    }
    fn defined(&self, name: &[u8]) -> bool {
        if self.script.lld && self.script.command_line_definitions.contains(name) {
            return true;
        }
        if self.values.contains_key(name) {
            self.assigned.contains(name)
        } else {
            self.source
                .lookup(name, 0)
                .is_some_and(|(_, section)| section != Some(SectionRef::Undefined))
        }
    }
    fn section(&self, name: &[u8]) -> Option<(u64, u64)> {
        self.section_exists(name).then_some((0, 0))
    }
    fn section_exists(&self, name: &[u8]) -> bool {
        self.output_index.get().contains_key(name)
    }
    fn section_identity(&self, name: &[u8]) -> SectionRef {
        self.output_index
            .get()
            .get(name)
            .copied()
            .flatten()
            .map_or_else(|| name.into(), SectionRef::Output)
    }
    fn section_ref(&self, section: &SectionRef) -> Option<(u64, u64)> {
        match section {
            SectionRef::Output(index) => self.outputs.get(*index as usize).map(|_| (0, 0)),
            SectionRef::Name(name) => self.section(name.as_bytes()),
            SectionRef::Undefined => Some((0, 0)),
        }
    }
    fn section_align(&self, name: &[u8]) -> Option<u64> {
        self.output_index
            .get()
            .get(name)
            .copied()
            .flatten()
            .map(|index| self.outputs[index as usize].align)
    }
    fn region(&self, name: &[u8]) -> Option<(u64, u64)> {
        let name = self.script.region_of(name);
        self.regions
            .iter()
            .find(|region| region.name == name)
            .map(|region| (region.origin, region.length))
    }
    fn headers_size(&self) -> u64 {
        self.headers
    }
    fn max_page_size(&self) -> u64 {
        self.page
    }
    fn common_page_size(&self) -> u64 {
        self.script.common_page_size()
    }
    fn segment_start(&self, name: &str) -> Option<u64> {
        self.script.overrides().segment(name)
    }
}

struct Source<'a, 'link> {
    input: &'a OwnerInputs<'a, 'link>,
    resolution: &'a Resolution<'link>,
    common_offsets: std::cell::OnceCell<FxHashMap<bald_input_types::GlobalId, u64>>,
    owners: &'a CrossRefOwners,
}

impl Source<'_, '_> {
    fn lookup(&self, name: &[u8], depth: usize) -> Option<(u64, Option<SectionRef>)> {
        if depth > self.resolution.linker_aliases.len() {
            return None;
        }
        let id = self.resolution.lookup_idx(name)?;
        let symbol = &self.resolution.globals[id.index()];
        Some(match symbol.def {
            Definition::Absolute { value, .. } => (value, None),
            Definition::Section(reference) => {
                let file = self.input.files.get(reference.file.index())?;
                let symbol = file.symbols.get(reference.sym.index())?;
                if symbol.is_abs() {
                    (symbol.st_value, None)
                } else {
                    let section = file.sym_real_section(reference.sym.index())?;
                    let owner = self
                        .input
                        .placements
                        .get(reference.file.index())?
                        .get(section.index())?
                        .out_sec
                        .output_section();
                    (
                        symbol.st_value,
                        Some(owner.map_or(SectionRef::Undefined, |section| {
                            SectionRef::Output(section.get())
                        })),
                    )
                }
            }
            Definition::Common { .. } => {
                let default = if symbol.tls & bald_resolve_types::TLS_COMMON != 0 {
                    &self.owners.tls_common
                } else {
                    &self.owners.common
                };
                let section = if let Some(&section) = self.owners.symbols.get(&id) {
                    (section != SCRIPT_ABSOLUTE).then_some(SectionRef::Output(section))
                } else if let Some(name) = self.owners.named.get(&id) {
                    Some(SectionRef::Name(name.as_ref().into()))
                } else {
                    default.as_ref().map(|target| match target {
                        CrossRefTarget::Output(section) => SectionRef::Output(*section),
                        CrossRefTarget::Named(name) => SectionRef::Name(name.as_ref().into()),
                    })
                };
                let offset = self
                    .common_offsets
                    .get_or_init(|| self.input.commons.iter().copied().collect())
                    .get(&id)
                    .copied()
                    .unwrap_or(0);
                (offset, section)
            }
            Definition::LinkerDefined => {
                if let Some(&(_, target)) = self
                    .resolution
                    .linker_aliases
                    .iter()
                    .find(|(alias, _)| *alias == name)
                {
                    return self.lookup(target, depth + 1);
                }
                let bound = bald_layout_script_bounds::bound(name, self.input.sections, 0)?;
                (
                    0,
                    bound
                        .section(self.input.sections)
                        .map(|section| SectionRef::Output(section.get())),
                )
            }
            Definition::Dynamic { .. } | Definition::DiscardedCommon { .. } => (0, None),
            Definition::WeakUndef | Definition::DeferredUndef => return None,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::OutputIndex;
    use bald_address_domains::FileOffset;
    use bald_address_domains::Lma;
    use bald_layout_merge_types::OutputSection;
    use std::cell::OnceCell;

    #[test]
    fn output_queries_lazily_keep_declarations_and_last_primary_identity() {
        let script = bald_script_parse::parse_linking_for(
            "SECTIONS { .empty : {} .same : {} .same : {} }",
            None,
            false,
            true,
        )
        .unwrap()
        .sections
        .unwrap();
        let outputs = [true, false, true, false].map(|primary| OutputSection {
            mbind_node: 0,
            name: b".same".as_slice().into(),
            flags: 0,
            sh_type: 1,
            size: 0,
            align: 1,
            addr: 0,
            lma: Lma::new(0),
            offset: FileOffset::new(0),
            inputs: bald_output_section_bits::HostedInputs::NONE,
            script_command: None,
            entsize: 0,
            rank: 0,
            script_name_primary: primary,
            backend_metadata: bald_output_section_bits::BackendMetadata::NONE,
            script_input_policy: bald_output_section_bits::ScriptInputPolicy::NONE,
        });
        let index = OutputIndex {
            script: &script,
            outputs: &outputs,
            entries: OnceCell::new(),
        };
        assert!(index.entries.get().is_none());
        assert_eq!(index.get().get(b".empty".as_slice()), Some(&None));
        assert_eq!(index.get().get(b".same".as_slice()), Some(&Some(2)));
        assert_eq!(index.get().get(b".missing".as_slice()), None);
        let initialized = index.get() as *const _;
        assert_eq!(index.get() as *const _, initialized);
    }
}
