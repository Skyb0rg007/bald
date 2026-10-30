//! Cold classification and final evaluation shared by authenticated data writers.
use anyhow::Result;
use bald_aarch64_pauth::{R_AARCH64_AUTH_ABS64, R_AARCH64_AUTH_IRELATIVE, R_AARCH64_AUTH_RELATIVE};
use bald_elf_abi::Rela;
use bald_elf_types::{STT_GNU_IFUNC, STT_SECTION};
use bald_input_types::{
    FileId, FileRef, GlobalId, InputSectionId, InputSymbolId, SectionRelocationId, SymbolId,
    SymbolValue,
};
use bald_layout_merge_types::{FragMap, OutputSection};
use bald_layout_placement::{Deletions, MERGE_SEC, Placement, legacy};
use bald_layout_types::{AuthDataSites, DynsymMap, GlobalSet, IpltTable};
use bald_reloc_scan::GF_INTERPOSABLE;
use bald_resolve_types::{Definition, Resolution};
use std::cell::OnceCell;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Kind {
    Relative,
    Symbolic(GlobalId),
    /// A fixed address uses symbol zero, so ASLR never adds the image base.
    Absolute,
    Ifunc(InputSymbolId),
    /// A nonpreemptible undefined symbol keeps its unsigned addend, without signing.
    Null,
}

#[derive(Clone, Copy)]
pub struct Binding<'a, 'link> {
    pub files: &'a [FileRef<'link>],
    pub resolution: &'a Resolution<'link>,
    pub global_flags: &'a [u8],
    pub preemptible: &'a GlobalSet,
}
impl Binding<'_, '_> {
    pub fn classify(self, target: InputSymbolId) -> Kind {
        // STN_UNDEF denotes a literal addend, unlike a named weak undefined.
        if target.sym.index() == 0 {
            return Kind::Absolute;
        }
        let obj = &self.files[target.file.index()];
        let symbol = &obj.symbols[target.sym.index()];
        let definition = if target.sym.index() >= obj.first_global {
            let global = self.resolution.file_globals[target.file.index()]
                [target.sym.index() - obj.first_global];
            let entry = &self.resolution.globals[global.index()];
            if matches!(entry.def, Definition::Dynamic { .. })
                || self.preemptible.contains(&global)
                || matches!(entry.def, Definition::WeakUndef)
                    && self.global_flags[global.index()] & GF_INTERPOSABLE != 0
            {
                return Kind::Symbolic(global);
            }
            match entry.def {
                Definition::WeakUndef | Definition::DeferredUndef => return Kind::Null,
                Definition::Absolute { .. } => return Kind::Absolute,
                Definition::Section(origin) => origin,
                Definition::LinkerDefined
                    if self
                        .resolution
                        .absolute_assigned
                        .binary_search(&global)
                        .is_ok() =>
                {
                    return Kind::Absolute;
                }
                Definition::LinkerDefined
                    if self
                        .resolution
                        .script_symbol(global)
                        .is_some_and(|symbol| symbol.sym_type == STT_GNU_IFUNC) =>
                {
                    return Kind::Ifunc(target);
                }
                Definition::Common { .. } | Definition::LinkerDefined => return Kind::Relative,
                Definition::DiscardedCommon { .. } => return Kind::Absolute,
                Definition::Dynamic { .. } => unreachable!(),
            }
        } else {
            target
        };
        let symbol = if definition == target {
            symbol
        } else {
            &self.files[definition.file.index()].symbols[definition.sym.index()]
        };
        if symbol.is_undef() {
            Kind::Null
        } else if symbol.sym_type() == STT_GNU_IFUNC {
            Kind::Ifunc(definition)
        } else if symbol.is_abs() {
            Kind::Absolute
        } else {
            Kind::Relative
        }
    }
}

#[derive(Clone, Copy)]
pub struct View<'a, 'link> {
    pub binding: Binding<'a, 'link>,
    pub outsecs: &'a [OutputSection],
    pub placements: &'a [&'link mut [Placement]],
    pub values: &'a [&'link [SymbolValue]],
    pub merge: &'a [FragMap<'link>],
    pub deletions: &'a Deletions,
    pub ifuncs: (&'a IpltTable, &'a [u64]),
}

/// Alias fallback is allowed only when a resolver has one canonical pointer.
/// Distinct symbols can share a resolver while owning different IPLT entries.
pub struct CanonicalIfuncs(rustc_hash::FxHashMap<u64, Option<u64>>);
impl CanonicalIfuncs {
    pub fn new(pairs: impl IntoIterator<Item = (u64, u64)>) -> Self {
        let mut values = rustc_hash::FxHashMap::default();
        for (resolver, pointer) in pairs {
            values
                .entry(resolver)
                .and_modify(|previous| {
                    if *previous != Some(pointer) {
                        *previous = None;
                    }
                })
                .or_insert(Some(pointer));
        }
        Self(values)
    }
    pub fn pointer(&self, resolver: u64) -> Option<u64> {
        self.0.get(&resolver).copied().flatten()
    }
}

#[derive(Clone, Copy, Debug)]
pub struct Record {
    pub source: InputSectionId,
    pub kind: Kind,
    pub address: u64,
    pub file_offset: u64,
    pub addend: u64,
    /// The complete original word: RELA leaves even its reserved low bits intact.
    pub encoded: u64,
    pub alignment: u64,
}
impl Record {
    pub fn relocation(self, dynsym: &DynsymMap) -> Result<Option<Rela>> {
        let (symbol, rtype) = match self.kind {
            Kind::Null => return Ok(None),
            Kind::Relative => (0, R_AARCH64_AUTH_RELATIVE),
            Kind::Absolute => (0, R_AARCH64_AUTH_ABS64),
            Kind::Ifunc(_) => (0, R_AARCH64_AUTH_IRELATIVE),
            Kind::Symbolic(global) => (
                u64::from(
                    dynsym
                        .get(global)
                        .ok_or_else(|| {
                            bald_error::implementation::missing(
                                "authenticated import missing from .dynsym",
                            )
                        })?
                        .get(),
                ),
                R_AARCH64_AUTH_ABS64,
            ),
        };
        Ok(Some(Rela {
            r_offset: self.address,
            r_info: (symbol << 32) | u64::from(rtype),
            r_addend: self.addend as i64,
        }))
    }
    pub fn packable(self) -> bool {
        self.kind == Kind::Relative
            && self.alignment >= 2
            && self.address & 1 == 0
            && i32::try_from(self.addend as i64).is_ok()
    }
}

impl View<'_, '_> {
    pub fn evaluate(self, file: FileId, site: SectionRelocationId) -> Result<Record> {
        self.evaluate_cached(file, site, &OnceCell::new())
    }
    fn evaluate_cached(
        self,
        file: FileId,
        site: SectionRelocationId,
        canonical: &OnceCell<CanonicalIfuncs>,
    ) -> Result<Record> {
        let obj = &self.binding.files[file.index()];
        let section = site.section().index();
        let relas = obj.relas_for(section)?;
        let rela = relas.at(site.relocation().index());
        let target = InputSymbolId::new(file, SymbolId::from_u32(rela.sym()));
        let mut kind = self.binding.classify(target);
        let placement = &self.placements[file.index()][section];
        let output = &self.outsecs[placement.out_sec.output_index()];
        let offset = self
            .deletions
            .remap(InputSectionId::new(file, site.section()), rela.r_offset);
        let offset = legacy::offset(obj, section, &output.name, offset)?;
        let input_offset = usize::try_from(rela.r_offset).map_err(|error| {
            bald_error::implementation::integer_context(
                error,
                "authenticated data offset exceeds host address space",
            )
        })?;
        let input_end = input_offset.checked_add(8).ok_or_else(|| {
            bald_error::implementation::missing("authenticated data offset overflows")
        })?;
        let encoded = obj
            .section_bytes(section)?
            .get(input_offset..input_end)
            .ok_or_else(|| {
                bald_error::implementation::missing(
                    "authenticated data relocation exceeds its input section",
                )
            })?;
        let encoded = if obj.big_endian {
            u64::from_be_bytes(encoded.try_into()?)
        } else {
            u64::from_le_bytes(encoded.try_into()?)
        };
        let addend = match kind {
            Kind::Null | Kind::Symbolic(_) => rela.r_addend as u64,
            Kind::Ifunc(origin) => {
                let key = bald_reloc::got_target(obj, self.binding.resolution, target)?;
                let value =
                    |key| bald_reloc::got_target_value(key, self.binding.resolution, self.values);
                let pointer = if self.ifuncs.0.slots.contains_key(&key) {
                    Some(value(key))
                } else {
                    None
                };
                let resolver = if pointer.is_some() {
                    0
                } else if self.binding.files[origin.file.index()].symbols[origin.sym.index()]
                    .is_undef()
                {
                    value(key) // An evaluated script-defined IFUNC alias.
                } else {
                    ifunc_resolver(
                        self.binding.files,
                        origin,
                        self.outsecs,
                        self.placements,
                        self.deletions,
                    )?
                };
                let pointer = pointer.or_else(|| {
                    canonical
                        .get_or_init(|| {
                            CanonicalIfuncs::new(
                                self.ifuncs
                                    .0
                                    .keys
                                    .iter()
                                    .zip(self.ifuncs.1)
                                    .map(|(&key, &raw)| (raw, value(key))),
                            )
                        })
                        .pointer(resolver)
                });
                if let Some(pointer) = pointer {
                    kind = Kind::Relative;
                    pointer
                } else {
                    resolver
                }
                .wrapping_add_signed(rela.r_addend)
            }
            Kind::Relative | Kind::Absolute => {
                let symbol = &obj.symbols[target.sym.index()];
                if let Some(section) = obj.sym_real_section(target.sym.index())
                    && symbol.sym_type() == STT_SECTION
                    && self.placements[file.index()][section.index()].out_sec == MERGE_SEC
                {
                    let p = &self.placements[file.index()][section.index()];
                    self.merge[p.merge_map().index()].map_addr(
                        self.outsecs,
                        symbol.st_value.wrapping_add_signed(rela.r_addend),
                    )?
                } else {
                    let addend =
                        bald_reloc::relaxed_addend(obj, self.deletions, target, rela.r_addend);
                    self.values[file.index()][target.sym.index()]
                        .resolved_value()
                        .wrapping_add_signed(addend)
                }
            }
        };
        Ok(Record {
            source: InputSectionId::new(file, site.section()),
            kind,
            address: output.addr + placement.offset + offset,
            file_offset: output.offset.get() + placement.offset + offset,
            addend,
            encoded,
            alignment: if output.is_nobits() {
                0
            } else {
                bald_reloc::relr_input_alignment(output, obj.sections[section].sh_addralign)
            },
        })
    }
    pub fn visit(
        self,
        sites: &AuthDataSites,
        mut emit: impl FnMut(Record) -> Result<()>,
    ) -> Result<()> {
        let canonical = OnceCell::new();
        for (file, entries) in sites {
            for &site in entries {
                emit(self.evaluate_cached(*file, site, &canonical)?)?;
            }
        }
        Ok(())
    }
}

/// Read a resolver's original code address, independent of canonical IPLT values.
pub fn ifunc_resolver(
    files: &[FileRef],
    origin: InputSymbolId,
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
    deletions: &Deletions,
) -> Result<u64> {
    let source = &files[origin.file.index()];
    let symbol = &source.symbols[origin.sym.index()];
    if let Some(section) = source.sym_real_section(origin.sym.index()) {
        let placement = &placements[origin.file.index()][section.index()];
        let output = placement.out_sec.output_section().ok_or_else(|| {
            bald_error::implementation::missing(
                "authenticated IFUNC resolver has no live output placement",
            )
        })?;
        let offset = deletions.remap(InputSectionId::new(origin.file, section), symbol.st_value);
        Ok(outsecs[output].addr + placement.offset + offset)
    } else {
        Ok(symbol.st_value)
    }
}

#[derive(Default)]
pub struct Counts {
    pub total: u64,
    pub relative: u64,
    pub first_textrel: Option<(usize, SectionRelocationId)>,
}

/// Count cold authenticated records before output addresses are assigned.
pub fn count(
    binding: Binding<'_, '_>,
    sites: &AuthDataSites,
    outsecs: &[OutputSection],
    placements: &[&mut [Placement]],
) -> Result<Counts> {
    let mut counts = Counts::default();
    for (file, entries) in sites {
        let object = &binding.files[file.index()];
        for &site in entries {
            let relas = object.relas_for(site.section().index())?;
            let rela = relas.at(site.relocation().index());
            let target = InputSymbolId::new(*file, SymbolId::from_u32(rela.sym()));
            let kind = binding.classify(target);
            if kind == Kind::Null {
                continue;
            }
            counts.total += 1;
            counts.relative += u64::from(kind == Kind::Relative);
            let output = &outsecs[placements[file.index()][site.section().index()]
                .out_sec
                .output_index()];
            if counts.first_textrel.is_none() && output.flags & bald_elf_types::SHF_WRITE == 0 {
                counts.first_textrel = Some((file.index(), site));
            }
        }
    }
    Ok(counts)
}

#[cfg(test)]
mod tests {
    use super::{Kind, Record};
    use bald_layout_types::DynsymMap;

    fn record(kind: Kind, value: i64) -> Record {
        Record {
            source: bald_input_types::InputSectionId::from_usize_unchecked(0, 0),
            kind,
            address: 0x2000,
            file_offset: 0x1000,
            addend: value as u64,
            encoded: 0x8123_4567_dead_beef,
            alignment: 8,
        }
    }
    #[test]
    fn packed_auth_addends_have_signed32_bounds_and_preserve_rela_schema() {
        for value in [i64::from(i32::MIN), -1, 0, i64::from(i32::MAX)] {
            let record = record(Kind::Relative, value);
            assert!(record.packable());
            assert_eq!(record.encoded, 0x8123_4567_dead_beef);
        }
        for value in [i64::from(i32::MIN) - 1, i64::from(i32::MAX) + 1] {
            assert!(!record(Kind::Relative, value).packable());
        }
        assert!(
            !Record {
                address: 0x2001,
                ..record(Kind::Relative, 1)
            }
            .packable()
        );
        assert!(
            !Record {
                alignment: 1,
                ..record(Kind::Relative, 1)
            }
            .packable()
        );
    }
    #[test]
    fn absolute_and_null_authentication_never_acquire_an_aslr_base() {
        let dynsym = DynsymMap::default();
        let absolute = record(Kind::Absolute, 17)
            .relocation(&dynsym)
            .unwrap()
            .unwrap();
        assert_eq!((absolute.r_info, absolute.r_addend), (580, 17));
        assert!(!record(Kind::Absolute, 17).packable());
        for value in [i64::MIN, -0x8000_0001, -7, 0, 17, 0x8000_0000, i64::MAX] {
            let weak = record(Kind::Null, value);
            assert_eq!(weak.addend, value as u64);
            assert!(weak.relocation(&dynsym).unwrap().is_none());
            assert!(!weak.packable());
        }
    }
    #[test]
    fn aliases_use_only_unambiguous_canonical_pointers() {
        for pairs in [vec![(3, 11), (3, 11), (7, 13)], vec![(7, 13), (3, 11)]] {
            let values = super::CanonicalIfuncs::new(pairs);
            assert_eq!(values.pointer(3), Some(11));
            assert_eq!(values.pointer(7), Some(13));
            assert_eq!(values.pointer(9), None);
        }
        for pairs in [vec![(3, 11), (3, 17)], vec![(3, 17), (3, 11), (3, 17)]] {
            assert_eq!(super::CanonicalIfuncs::new(pairs).pointer(3), None);
        }
    }
}
