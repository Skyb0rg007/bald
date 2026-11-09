//! Keep positional assignments attached to the inputs an LTO pass retains.
use bald_input_types::RawInput;
use rustc_hash::FxHashMap;
type Identity = (u8, usize, u32, usize);
fn identities<'a>(inputs: &'a [RawInput<'_>]) -> impl Iterator<Item = Identity> + 'a {
    let mut occurrences = FxHashMap::default();
    inputs.iter().map(move |input| {
        // Binding rewrites retain source names and ranks while replacing parse records.
        let key = match input {
            RawInput::Object(object) => (0, object.name.as_ptr() as usize, object.origin.rank()),
            RawInput::Member(member) => (0, member.name.as_ptr() as usize, member.rank),
            RawInput::Lto(unit) => (2, std::ptr::from_ref(*unit) as usize, 0),
            RawInput::Dso(dso) => (3, std::ptr::from_ref(&**dso) as usize, 0),
        };
        let occurrence = occurrences.entry(key).or_insert(0);
        let identity = (key.0, key.1, key.2, *occurrence);
        *occurrence += 1;
        identity
    })
}
pub(super) fn capture(inputs: &[RawInput<'_>], enabled: bool) -> Option<Vec<Identity>> {
    enabled.then(|| identities(inputs).collect())
}
/// New donor/plugin/dependent-library units open after the original inputs.
pub(super) fn openings(original: &[Identity], inputs: &[RawInput<'_>]) -> Vec<usize> {
    let indices: FxHashMap<_, _> = original.iter().copied().enumerate().map(|(i, key)| (key, i)).collect();
    identities(inputs)
        .map(|key| indices.get(&key).copied().unwrap_or(original.len()))
        .chain(Some(original.len()))
        .collect()
}
pub(super) fn remap<'a>(
    original: &[Identity],
    inputs: &[RawInput<'_>],
    positions: impl IntoIterator<Item = &'a mut usize>,
    generated: (usize, usize),
) {
    let indices: FxHashMap<_, _> = identities(inputs).enumerate().map(|(i, identity)| (identity, i)).collect();
    let mut boundaries = vec![inputs.len(); original.len() + 1];
    let mut preceding = 0;
    for (index, key) in original.iter().enumerate() {
        if let Some(&at) = indices.get(key) {
            preceding = preceding.max(at + 1);
        }
        boundaries[index] = preceding;
    }
    for (index, key) in original.iter().enumerate().rev() {
        boundaries[index] = indices.get(key).copied().unwrap_or_else(|| {
            if key.0 == 2 && generated.1 != 0 { generated.0.max(boundaries[index]) } else { boundaries[index + 1] }
        });
    }
    for position in positions {
        *position = boundaries.get(*position).copied().unwrap_or(inputs.len());
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rewritten_repeated_native_members_preserve_each_original_boundary() {
        let member = |data: &'static [u8]| bald_input_types::MemberUnit {
            name: "lib.a(x)",
            data,
            archive_name_len: 5,
            rank: 2,
            grouped: false.into(),
            read_until: Default::default(),
            syms: &[],
            meta: &[],
            has_deplibs: false,
        };
        let old = [member(b"old"), member(b"same listing")];
        let rewritten = [member(b"rewritten"), member(b"same listing")];
        let original: Vec<_> = identities(&[RawInput::Member(&old[0]), RawInput::Member(&old[1])]).collect();
        let inputs = [RawInput::Member(&rewritten[0]), RawInput::Member(&rewritten[1])];
        let mut boundaries = [0, 1, 2];
        remap(&original, &inputs, &mut boundaries, (0, 0));
        assert_eq!(boundaries, [0, 1, 2]);
    }
}
