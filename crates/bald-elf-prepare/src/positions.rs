//! Keep positional assignments attached to the inputs an LTO pass retains.
use bald_input_types::RawInput;
use std::collections::HashMap;

type Identity = (u8, usize);
fn identity(input: &RawInput<'_>) -> Identity {
    match input {
        RawInput::Object(object) => (0, std::ptr::from_ref(*object) as usize),
        RawInput::Member(member) => (1, std::ptr::from_ref(*member) as usize),
        RawInput::Lto(unit) => (2, std::ptr::from_ref(*unit) as usize),
        RawInput::Dso(dso) => (3, std::ptr::from_ref(&**dso) as usize),
    }
}

pub(super) fn capture(
    inputs: &[RawInput<'_>],
    definitions: &[(Vec<u8>, usize, bool)],
) -> Option<Vec<Identity>> {
    (!definitions.is_empty() && inputs.iter().any(|input| matches!(input, RawInput::Lto(_))))
        .then(|| inputs.iter().map(identity).collect())
}

pub(super) fn remap(
    original: &[Identity],
    inputs: &[RawInput<'_>],
    definitions: &mut [(Vec<u8>, usize, bool)],
    generated: (usize, usize),
) {
    let indices: HashMap<_, _> = inputs
        .iter()
        .enumerate()
        .map(|(i, input)| (identity(input), i))
        .collect();
    let mut boundaries = vec![inputs.len(); original.len() + 1];
    for (index, key) in original.iter().enumerate().rev() {
        boundaries[index] = indices.get(key).copied().unwrap_or_else(|| {
            if key.0 == 2 && generated.1 != 0 {
                generated.0
            } else {
                boundaries[index + 1]
            }
        });
    }
    for (_, position, _) in definitions {
        *position = boundaries.get(*position).copied().unwrap_or(inputs.len());
    }
}
