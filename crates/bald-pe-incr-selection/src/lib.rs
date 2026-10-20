//! Fresh frontend selection evidence, scoped to the exact bytes it read.
#![forbid(unsafe_code)]
use bald_coff::CoffObject;
use bald_pe_incr_state::state::State;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub struct Selected {
    objects: Vec<(String, [u8; 16])>,
    archives: Vec<(String, u128)>,
    imports: Vec<Vec<u8>>,
}
fn semantic(name: &str) -> bool {
    // Backend spare slots are constant; auto-import state has its own ledger.
    !matches!(name, "<incremental>" | "<auto-import>")
}
fn digest(data: &[u8]) -> u128 {
    twox_hash::XxHash3_128::oneshot(data)
}
impl Selected {
    pub fn owner_names(&self) -> impl Iterator<Item = &str> {
        self.objects.iter().map(|o| o.0.as_str())
    }
    pub fn has_imports(&self) -> bool {
        !self.imports.is_empty()
    }
    pub fn capture(
        objects: &[CoffObject<'_>],
        paths: &[PathBuf],
        data: &[&[u8]],
        imports: &[bald_coff_archive::ShortImport],
    ) -> Self {
        Self {
            imports: bald_pe_guid::codec::fields(imports),
            objects: objects
                .iter()
                .filter(|o| semantic(&o.name))
                .map(|o| (o.name.clone(), bald_pe_write_plan::coff_content_digest(o)))
                .collect(),
            archives: paths
                .iter()
                .zip(data)
                .filter(|(_, d)| bald_coff_archive::is_archive(d))
                .map(|(p, d)| (p.display().to_string(), digest(d)))
                .collect(),
        }
    }
    /// Membership and order are exact. Bind any relaxed index proof to the
    /// frontend's bytes; a concurrent archive edit must not borrow its result.
    pub fn matches<D: AsRef<[u8]>>(&self, state: &State, changed: &BTreeMap<String, D>) -> bool {
        let names = if has_order(state) {
            ordered_indices(state).is_some_and(|indices| {
                names_match(
                    &self.objects,
                    indices.into_iter().map(|i| state.objects[i].name.as_str()),
                )
            })
        } else {
            names_match(&self.objects, state.objects.iter().map(|o| o.name.as_str()))
        };
        names
            && state
                .archives
                .iter()
                .map(|a| a.0.as_str())
                .eq(self.archives.iter().map(|a| a.0.as_str()))
            && self.archives.iter().all(|(name, hash)| {
                changed
                    .get(name)
                    .is_none_or(|bytes| digest(bytes.as_ref()) == *hash)
            })
    }
    /// A matching selected name is insufficient when a loose source changes
    /// between frontend loading and the patch's stable reads.
    pub fn refresh_guid(&self, state: &mut State) {
        if let Some(imports) = &mut state.guid_imports
            && *imports != self.imports
        {
            *imports = self.imports.clone();
            state.guid_imports_updated = true;
        }
    }
    pub fn objects_match(&self, state: &State, found: &[(usize, &[u8])]) -> bool {
        if has_order(state) {
            ordered_indices(state).is_some_and(|indices| {
                objects_match(
                    &self.objects,
                    indices.into_iter().map(|i| {
                        let object = &state.objects[i];
                        (i, object.name.as_str(), object.digest)
                    }),
                    found,
                )
            })
        } else {
            objects_match(
                &self.objects,
                state
                    .objects
                    .iter()
                    .enumerate()
                    .map(|(i, o)| (i, o.name.as_str(), o.digest)),
                found,
            )
        }
    }
}
fn has_order(state: &State<'_>) -> bool {
    state
        .roots
        .as_ref()
        .and_then(|r| r.selection_order.as_ref())
        .is_some_and(|o| o.owners.is_some())
}
#[inline(never)]
fn ordered_indices(state: &State<'_>) -> Option<Vec<usize>> {
    let owners = state
        .roots
        .as_ref()?
        .selection_order
        .as_ref()?
        .owners
        .as_deref()?;
    let mut selected = 0;
    (0..state.objects.len())
        .map(|i| {
            if semantic(&state.objects[i].name) {
                let index = usize::try_from(*owners.get(selected)?).ok()?;
                selected += 1;
                Some(index)
            } else {
                Some(i)
            }
        })
        .collect()
}
fn names_match<'a>(expected: &[(String, [u8; 16])], actual: impl Iterator<Item = &'a str>) -> bool {
    actual
        .filter(|name| semantic(name))
        .eq(expected.iter().map(|o| o.0.as_str()))
}
fn objects_match<'a>(
    expected: &[(String, [u8; 16])],
    actual: impl Iterator<Item = (usize, &'a str, [u8; 16])>,
    found: &[(usize, &[u8])],
) -> bool {
    let changes: BTreeMap<_, _> = found.iter().copied().collect();
    let mut expected = expected.iter();
    for (index, name, old) in actual.filter(|(_, name, _)| semantic(name)) {
        let Some((selected, hash)) = expected.next() else {
            return false;
        };
        if name != selected
            || changes.get(&index).map_or(Some(old), |bytes| {
                bald_pe_write_plan::coff_bytes_digest(bytes)
            }) != Some(*hash)
        {
            return false;
        }
    }
    expected.next().is_none()
}
#[cfg(test)]
mod tests {
    use super::{Selected, names_match, objects_match};
    fn data(value: u8) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
        bytes.push(value);
        bytes
    }
    #[test]
    fn selected_membership_and_load_order_are_both_required() {
        let expected = vec![("one".into(), [1; 16]), ("two".into(), [2; 16])];
        assert!(names_match(
            &expected,
            ["one", "<auto-import>", "two", "<incremental>"].into_iter()
        ));
        for actual in [
            vec!["two", "one"],
            vec!["one"],
            vec!["one", "two", "extra"],
            vec!["one", "one"],
        ] {
            assert!(!names_match(&expected, actual.into_iter()));
        }
        assert!(!names_match(
            &expected,
            ["one", "<resources>", "two"].into_iter()
        ));
    }
    #[test]
    fn selected_bytes_must_match_current_patch_reads() {
        let a = data(1);
        let b = data(2);
        let old = bald_pe_write_plan::coff_bytes_digest(&a).unwrap();
        let new = bald_pe_write_plan::coff_bytes_digest(&b).unwrap();
        let expected = vec![("one".into(), new)];
        assert!(objects_match(
            &expected,
            [(3, "one", old)].into_iter(),
            &[(3, &b)]
        ));
        assert!(!objects_match(
            &expected,
            [(3, "one", old)].into_iter(),
            &[(3, &a)]
        ));
        assert!(!objects_match(
            &expected,
            [(3, "one", old)].into_iter(),
            &[]
        ));
        assert!(!objects_match(
            &expected,
            [(3, "one", old)].into_iter(),
            &[(3, &[])]
        ));
        assert!(!objects_match(
            &expected,
            [(3, "one", new), (4, "extra", old)].into_iter(),
            &[]
        ));
        assert!(!objects_match(&expected, std::iter::empty(), &[]));
    }
    #[test]
    fn capture_uses_semantic_coff_bytes_and_exact_archive_bytes() {
        let data = data(7);
        let object = bald_coff::CoffObject::parse("one", &data).unwrap();
        let archive = b"!<arch>\n";
        let captured = Selected::capture(&[object], &["members.lib".into()], &[archive], &[]);
        assert_eq!(
            captured.objects,
            vec![(
                "one".into(),
                bald_pe_write_plan::coff_bytes_digest(&data).unwrap()
            )]
        );
        assert_eq!(
            captured.archives,
            vec![("members.lib".into(), super::digest(archive))]
        );
        assert_ne!(captured.archives[0].1, super::digest(b"!<arch>\nchanged"));
    }
}
