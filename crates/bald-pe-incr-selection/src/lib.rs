#![forbid(unsafe_code)]

use bald_coff::CoffObject;
use bald_pe_incr_state::state::State;
use std::collections::BTreeMap;
use std::path::PathBuf;

pub struct Selected<'a> {
    /// Each object's digest, or none when it comes from a file whose
    /// identity the cache proves unchanged: it is what the state recorded.
    objects: Vec<(String, Option<[u8; 16]>)>,
    /// The archives the frontend read, compared with the patch's reads only
    /// where those changed: hashing them all took 0.13 s for Debug clang.
    archives: Vec<(String, &'a [u8])>,
    imports: Vec<Vec<u8>>,
}
fn semantic(name: &str) -> bool {
    // Backend spare slots are constant; auto-import state has its own ledger.
    !matches!(
        bald_coff_types::SyntheticObject::of(name),
        Some(bald_coff_types::SyntheticObject::Incremental | bald_coff_types::SyntheticObject::AutoImport)
    )
}
/// The object the linker compiles from the link's resources. It owns
/// symbols like an input, but no frontend selection contains it: it is
/// made after archive selection, from inputs selection cannot change.
pub fn linker_made(name: &str) -> bool {
    bald_coff_types::SyntheticObject::Resources.is(name)
}
impl<'a> Selected<'a> {
    pub fn owner_names(&self) -> impl Iterator<Item = &str> {
        self.objects.iter().map(|o| o.0.as_str())
    }
    pub fn has_imports(&self) -> bool {
        !self.imports.is_empty()
    }
    /// `unchanged`: whether an input file still has the identity the cache
    /// recorded for it, read when the link loaded it.
    pub fn capture(
        objects: &[CoffObject<'_>],
        paths: &[PathBuf],
        data: &[&'a [u8]],
        imports: &[bald_coff_archive::ShortImport],
        unchanged: &(dyn Fn(&std::path::Path) -> bool + Sync),
    ) -> Self {
        use rayon::prelude::*;
        // An object's input: a loose object's path, or its archive's.
        let files: std::collections::HashMap<String, &std::path::Path> =
            (paths.iter()).map(|path| (bald_input_file_name::of_path(path).into_owned(), path.as_path())).collect();
        let file =
            |name: &str| files.get(name).or_else(|| files.get(name.strip_suffix(')')?.rsplit_once('(')?.0)).copied();
        Self {
            imports: bald_pe_guid::codec::fields(imports),
            // Digests of the rest: hundreds of megabytes in Debug links.
            objects: objects
                .par_iter()
                .filter(|o| semantic(&o.name))
                .map(|o| {
                    let digest = file(&o.name).is_none_or(|path| !unchanged(path));
                    (o.name.clone(), digest.then(|| bald_pe_write_plan::coff_content_digest(o)))
                })
                .collect(),
            archives: paths
                .iter()
                .zip(data)
                .filter(|(_, d)| bald_coff_archive::is_archive(d))
                .map(|(p, d)| (p.display().to_string(), *d))
                .collect(),
        }
    }
    /// Membership and order are exact. Bind any relaxed index proof to the
    /// frontend's bytes; a concurrent archive edit must not borrow its result.
    pub fn matches<D: AsRef<[u8]>>(&self, state: &State, changed: &BTreeMap<String, D>) -> bool {
        let names = if has_order(state) {
            ordered_indices(state).is_some_and(|indices| {
                names_match(&self.objects, indices.into_iter().map(|i| state.objects[i].name.as_str()))
            })
        } else {
            names_match(&self.objects, state.objects.iter().map(|o| o.name.as_str()))
        };
        names
            && state.archives.iter().map(|a| a.0.as_str()).eq(self.archives.iter().map(|a| a.0.as_str()))
            && self.archives.iter().all(|(name, read)| changed.get(name).is_none_or(|bytes| same(bytes.as_ref(), read)))
    }
    /// A matching selected name is insufficient when a loose source changes
    /// between frontend loading and the patch's stable reads.
    pub fn refresh_guid(&self, state: &mut State) {
        if let Some(imports) = &mut state.guid_imports
            && bald_pe_guid::codec::refresh(imports, &self.imports)
        {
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
                state.objects.iter().enumerate().map(|(i, o)| (i, o.name.as_str(), o.digest)),
                found,
            )
        }
    }
}
/// Whether two reads of an archive agree, hundreds of megabytes compared in parallel.
fn same(a: &[u8], b: &[u8]) -> bool {
    use rayon::prelude::*;
    const PIECE: usize = 1 << 20;
    a.len() == b.len() && a.par_chunks(PIECE).zip(b.par_chunks(PIECE)).all(|(a, b)| a == b)
}
fn has_order(state: &State<'_>) -> bool {
    state.roots.as_ref().and_then(|r| r.selection_order.as_ref()).is_some_and(|o| o.owners.is_some())
}
#[inline(never)]
fn ordered_indices(state: &State<'_>) -> Option<Vec<usize>> {
    let owners = state.roots.as_ref()?.selection_order.as_ref()?.owners.as_deref()?;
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
fn names_match<'a>(expected: &[(String, Option<[u8; 16]>)], actual: impl Iterator<Item = &'a str>) -> bool {
    actual.filter(|name| selectable(name)).eq(expected.iter().map(|o| o.0.as_str()))
}
/// What the frontend's selection can contain.
fn selectable(name: &str) -> bool {
    semantic(name) && !linker_made(name)
}
fn objects_match<'a>(
    expected: &[(String, Option<[u8; 16]>)],
    actual: impl Iterator<Item = (usize, &'a str, [u8; 16])>,
    found: &[(usize, &[u8])],
) -> bool {
    let changes: BTreeMap<_, _> = found.iter().copied().collect();
    let mut expected = expected.iter();
    for (index, name, old) in actual.filter(|(_, name, _)| selectable(name)) {
        let Some((selected, hash)) = expected.next() else {
            return false;
        };
        if name != selected
            || changes.get(&index).map_or(Some(old), |bytes| bald_pe_write_plan::coff_bytes_digest(bytes))
                != Some(hash.unwrap_or(old))
        {
            return false;
        }
    }
    expected.next().is_none()
}
#[cfg(test)]
mod tests {
    use super::{Selected, names_match, objects_match};
    use bald_binary_read::endian::{ByteOrder, Le};
    fn data(value: u8) -> Vec<u8> {
        let mut bytes = vec![0; 20];
        Le::put_at::<u16>(&mut bytes, 0, 0x8664u16);
        bytes.push(value);
        bytes
    }
    #[test]
    fn selected_membership_and_load_order_are_both_required() {
        let expected = vec![("one".into(), Some([1; 16])), ("two".into(), Some([2; 16]))];
        assert!(names_match(&expected, ["one", "<auto-import>", "two", "<incremental>"].into_iter()));
        for actual in [vec!["two", "one"], vec!["one"], vec!["one", "two", "extra"], vec!["one", "one"]] {
            assert!(!names_match(&expected, actual.into_iter()));
        }
        // The linker makes its resource object after selection.
        assert!(names_match(&expected, ["one", "two", "<resources>"].into_iter()));
    }
    #[test]
    fn selected_bytes_must_match_current_patch_reads() {
        let a = data(1);
        let b = data(2);
        let old = bald_pe_write_plan::coff_bytes_digest(&a).unwrap();
        let new = bald_pe_write_plan::coff_bytes_digest(&b).unwrap();
        let expected = vec![("one".into(), Some(new))];
        assert!(objects_match(&expected, [(3, "one", old)].into_iter(), &[(3, &b)]));
        assert!(!objects_match(&expected, [(3, "one", old)].into_iter(), &[(3, &a)]));
        assert!(!objects_match(&expected, [(3, "one", old)].into_iter(), &[]));
        assert!(!objects_match(&expected, [(3, "one", old)].into_iter(), &[(3, &[])]));
        assert!(!objects_match(&expected, [(3, "one", new), (4, "extra", old)].into_iter(), &[]));
        assert!(!objects_match(&expected, std::iter::empty(), &[]));
        // From a file the cache proves unchanged, the frontend read what the
        // state recorded: the patch must not have found it changed.
        let unchanged = vec![("one".into(), None)];
        assert!(objects_match(&unchanged, [(3, "one", old)].into_iter(), &[]));
        assert!(!objects_match(&unchanged, [(3, "one", old)].into_iter(), &[(3, &b)]));
    }
    #[test]
    fn capture_uses_semantic_coff_bytes_and_exact_archive_bytes() {
        let data = data(7);
        let object = bald_coff::CoffObject::parse("one", &data).unwrap();
        let archive = b"!<arch>\n";
        let captured =
            Selected::capture(std::slice::from_ref(&object), &["members.lib".into()], &[archive], &[], &|_| false);
        assert_eq!(
            captured.objects,
            vec![("one".into(), bald_pe_write_plan::coff_bytes_digest(&data).unwrap().into())]
        );
        assert_eq!(captured.archives, vec![("members.lib".into(), &archive[..])]);
        // A loose object whose file kept its recorded identity is not hashed.
        let captured =
            Selected::capture(&[object], &["one".into()], &[&data], &[], &|path| path == std::path::Path::new("one"));
        assert_eq!(captured.objects, vec![("one".into(), None)]);
    }
}
