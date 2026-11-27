//! Resolve real IR COMDATs against native inputs before LLVM optimizes them.
pub mod weak;
use anyhow::{Result, bail};
use bald_coff::CoffObject;
use bald_coff_types::{IMAGE_SYM_CLASS_STATIC, IMAGE_SYM_CLASS_WEAK_EXTERNAL, SymbolId};
use bald_llvm_lto_bridge::Probe;
use bald_pe_comdat::{Comdat, lto_roles, select_comdats};
use rustc_hash::FxHashMap;
use std::collections::VecDeque;

#[derive(Default)]
pub struct Selection {
    pub strong: bald_pe_lto_policy::Selection,
    pub weak: weak::Selection,
    pub native: FxHashMap<usize, VecDeque<Vec<Option<bool>>>>,
    pub mingw: bool,
    pub gnu_ld: bool,
    /// Duplicate COMDATs keep their first copy under FORCE:MULTIPLE.
    pub force_multiple: bool,
    pub duplicate_weak: bool,
    pub duplicates: Vec<bald_pe_warning::Warning>,
    pub directives: Vec<u8>,
}
impl Selection {
    pub fn select_weak(
        &mut self,
        native: &[&CoffObject<'_>],
        bindings: &bald_pe_lto_support::symbols::Bindings,
        positions: &[usize],
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        let rejected = self.weak.select(native, bindings, positions)?;
        if self.duplicate_weak {
            if !self.force_multiple
                && let Some(first) = self.weak.duplicates.first()
            {
                bail!("{first}");
            }
            self.duplicates.extend(self.weak.duplicates.iter().cloned());
        }
        Ok(rejected)
    }
    pub fn select(
        &mut self,
        native: &[&CoffObject<'_>],
        probes: &[Probe<'_>],
        positions: (&[usize], &[usize]),
        weak: &bald_pe_lto_support::symbols::Bindings,
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        self.directives.clear();
        self.duplicates.clear();
        let mut rejected = self.select_weak(native, weak, positions.0)?;
        let mut objects = native
            .iter()
            .map(|o| -> Result<_> {
                let mut object = CoffObject::parse(o.name.clone(), o.data)?;
                self.strong.apply(&mut object)?;
                self.weak.apply(&mut object);
                Ok(object)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for probe in probes {
            let mut object = CoffObject::parse(format!("<lto-selection:{}>", probe.module), probe.bytes)?;
            let targets = object
                .symbols
                .iter()
                .enumerate()
                .filter_map(|(index, symbol)| {
                    (symbol.storage_class == IMAGE_SYM_CLASS_WEAK_EXTERNAL
                        && rejected.iter().any(|(module, name)| {
                            *module == probe.module && name.strip_prefix(b"\0") == Some(object.symbol_name(symbol))
                        }))
                    .then(|| object.weak_external(SymbolId::from_usize_unchecked(index)).map(|(target, _)| target))
                    .flatten()
                })
                .collect::<Vec<_>>();
            for target in targets {
                object.symbols[target.index()].storage_class = IMAGE_SYM_CLASS_STATIC;
            }
            for (index, section) in object.sections.iter().enumerate() {
                if object.section_name_at(index) == b".drectve" {
                    self.directives.extend_from_slice(object.section_data(section));
                    self.directives.push(b' ');
                }
            }
            objects.push(object);
        }
        let mut order: Vec<_> = (0..objects.len()).collect();
        order.sort_by_key(|&index| {
            if index < native.len() { positions.0[index] } else { positions.1[probes[index - native.len()].module] }
        });
        let mut inverse = vec![0; order.len()];
        let mut objects: Vec<_> = objects.into_iter().map(Some).collect();
        let objects: Vec<_> = order
            .into_iter()
            .enumerate()
            .map(|(position, index)| {
                inverse[index] = position;
                objects[index].take().unwrap()
            })
            .collect();
        let mut roles = lto_roles(&objects, &inverse[native.len()..])?;
        // Probe codegen also invents .refptr and literal COMDATs. They have
        // no IR group to reject or preserve, and the final codegen may emit
        // a different set. Leave their native copies for final selection too.
        let ir_groups: rustc_hash::FxHashSet<_> = probes.iter().flat_map(Probe::comdats).collect();
        for row in &mut roles {
            for role in row {
                if matches!(role, Some(Comdat::Leader { key, .. }) if !ir_groups.contains(*key)) {
                    *role = None;
                }
            }
        }
        // Native NODUPLICATES and IR selectany contributions elect their
        // first copy before final COFF selection. Probe codegen's different
        // selection modes must not turn this election into a mismatch error.
        let mut native_strong = FxHashMap::default();
        let mut counts = FxHashMap::<&[u8], (usize, bool)>::default();
        for &index in &inverse[..native.len()] {
            for (section, role) in roles[index].iter().enumerate() {
                if let Some(Comdat::Leader { key, selection }) = role {
                    counts.entry(key).or_default().1 = true;
                    if *selection == bald_coff_types::IMAGE_COMDAT_SELECT_NODUPLICATES {
                        native_strong.entry(*key).or_insert((index, section));
                    }
                }
            }
        }
        if !native_strong.is_empty() {
            elect_selectany(
                &mut roles,
                &native_strong,
                probes.iter().enumerate().map(|(i, probe)| (inverse[native.len() + i], probe.module)),
                &mut rejected,
            );
        }
        for row in &roles {
            for role in row {
                if let Some(Comdat::Leader { key, .. }) = role {
                    counts.entry(key).or_default().0 += 1;
                }
            }
        }
        let force = self.force_multiple.then_some(&mut self.duplicates);
        let mut warnings = Vec::new();
        let kept = if self.gnu_ld {
            bald_pe_comdat::select_comdats_gnu(&objects, &roles, force, &mut warnings)?
        } else {
            select_comdats(&objects, &roles, self.mingw, force)?
        };
        self.duplicates.extend(warnings);
        self.native.clear();
        for (i, object) in native.iter().enumerate() {
            self.native.entry(object.data.as_ptr() as usize).or_default().push_back(
                roles[inverse[i]]
                    .iter()
                    .zip(&kept[inverse[i]])
                    .map(|(role, keep)| match role {
                        // A kept native associate must still follow its parent
                        // during GC; recording `true` would make it independent.
                        Some(Comdat::Associative { .. }) if *keep => None,
                        _ => role.is_some().then_some(*keep),
                    })
                    .collect(),
            );
        }
        for (i, probe) in probes.iter().enumerate() {
            let index = inverse[native.len() + i];
            for (role, keep) in roles[index].iter().zip(&kept[index]) {
                if let Some(Comdat::Leader { key, .. }) = role {
                    if !keep {
                        rejected.push((probe.module, key.to_vec()));
                    } else if let Some(&(count, native)) = counts.get(key)
                        && count > 1
                    {
                        if self.mingw || native {
                            // Separate native contributions and MinGW weak
                            // winners can outlive the selected copy's local user.
                            probe.preserve_comdat(key);
                        } else {
                            // Shared IR-only MSVC groups are one LTO definition;
                            // their selection must not inhibit internalization.
                            probe.select_comdat(key);
                        }
                    }
                }
            }
        }
        Ok(rejected)
    }
}

fn elect_selectany<'a>(
    roles: &mut [Vec<Option<Comdat<'a>>>],
    native: &FxHashMap<&'a [u8], (usize, usize)>,
    probes: impl Iterator<Item = (usize, usize)>,
    rejected: &mut Vec<(usize, Vec<u8>)>,
) {
    for (index, module) in probes {
        for section in 0..roles[index].len() {
            if let Some(Comdat::Leader { key, selection: bald_coff_types::IMAGE_COMDAT_SELECT_ANY }) =
                roles[index][section]
                && let Some(&(native_index, native_section)) = native.get(key)
            {
                if native_index < index {
                    rejected.push((module, key.to_vec()));
                    roles[index][section] = Some(Comdat::Discarded);
                } else {
                    roles[native_index][native_section] = Some(Comdat::Discarded);
                }
            }
        }
    }
}

#[cfg(test)]
mod ordered {
    use super::{Comdat, FxHashMap, elect_selectany};
    use bald_coff_types::{IMAGE_COMDAT_SELECT_ANY, IMAGE_COMDAT_SELECT_NODUPLICATES};

    #[test]
    fn native_and_ir_selectany_keep_the_first_input_contribution() {
        for native_first in [true, false] {
            let native_index = usize::from(!native_first);
            let ir_index = 1 - native_index;
            let mut roles = vec![Vec::new(); 2];
            roles[native_index] = vec![Some(Comdat::Leader { key: b"s", selection: IMAGE_COMDAT_SELECT_NODUPLICATES })];
            roles[ir_index] = vec![Some(Comdat::Leader { key: b"s", selection: IMAGE_COMDAT_SELECT_ANY })];
            let native = FxHashMap::from_iter([(b"s".as_slice(), (native_index, 0))]);
            let mut rejected = Vec::new();
            elect_selectany(&mut roles, &native, [(ir_index, 7)].into_iter(), &mut rejected);
            assert!(matches!(roles[0][0], Some(Comdat::Leader { .. })));
            assert!(matches!(roles[1][0], Some(Comdat::Discarded)));
            assert_eq!(rejected, if native_first { vec![(7, b"s".to_vec())] } else { Vec::new() });
        }
    }
}
