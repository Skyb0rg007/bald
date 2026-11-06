//! Resolve generated selection objects before LLVM performs cross-module optimization.
use anyhow::Result;
use bald_coff::CoffObject;
use bald_llvm_lto_bridge::Probe;
use bald_pe_comdat::{Comdat, comdat_info, select_comdats};
use rustc_hash::FxHashMap;
use std::collections::VecDeque;

#[derive(Default)]
pub struct Selection {
    pub strong: bald_pe_lto_policy::Selection,
    pub weak: crate::weak::Selection,
    pub native: FxHashMap<usize, VecDeque<Vec<Option<bool>>>>,
    /// A GNU-style (MinGW) link: see `select_comdats`.
    pub mingw: bool,
    pub gnu_ld: bool,
    /// `/FORCE:MULTIPLE` or `--allow-multiple-definition`: a duplicate
    /// COMDAT keeps its first copy.
    pub force_multiple: bool,
    /// The duplicates the last selection kept the first copy of.
    pub duplicates: Vec<String>,
    /// Contracts emitted by loaded IR probes survive losing definitions.
    pub directives: Vec<u8>,
}
impl Selection {
    pub fn select(
        &mut self,
        native: &[&CoffObject<'_>],
        probes: &[Probe<'_>],
        positions: (&[usize], &[usize]),
        weak: &[rustc_hash::FxHashSet<Vec<u8>>],
    ) -> Result<Vec<(usize, Vec<u8>)>> {
        self.directives.clear();
        // Reparse original views: prior extraction rounds may carry decisions
        // that must be reconsidered when another archive member is selected.
        let mut objects = native
            .iter()
            .map(|o| -> bald_error::Result<_> {
                let object = CoffObject::parse(o.name.clone(), o.data)?;
                Ok(object)
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        for probe in probes {
            let object = CoffObject::parse(format!("<lto-selection:{}>", probe.module), probe.bytes)?;
            for (index, section) in object.sections.iter().enumerate() {
                if object.section_name_at(index) == b".drectve" {
                    self.directives.extend_from_slice(object.section_data(section));
                    self.directives.push(b' ');
                }
            }
            objects.push(object);
        }
        // Probes model the IR definitions being selected; they are not native
        // overrides and must never reject their own original weak definitions.
        let mut rejected = self.weak.select(&objects[..native.len()].iter().collect::<Vec<_>>(), weak)?;
        for object in &mut objects[..native.len()] {
            self.weak.apply(object);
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
        let roles = objects.iter().map(comdat_info).collect::<Result<Vec<_>>>()?;
        self.duplicates.clear();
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
                    .map(|(role, keep)| role.is_some().then_some(*keep))
                    .collect(),
            );
        }
        for (i, probe) in probes.iter().enumerate() {
            let index = inverse[native.len() + i];
            for (role, keep) in roles[index].iter().zip(&kept[index]) {
                if !keep && let Some(Comdat::Leader { key, .. }) = role {
                    rejected.push((probe.module, key.to_vec()));
                }
            }
        }
        Ok(rejected)
    }
}
