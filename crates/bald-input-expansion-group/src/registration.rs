use bald_input_types::RawInput;
pub(super) fn key(unit: &RawInput<'_>) -> Option<(usize, usize)> {
    let name = match unit {
        RawInput::Object(object) => object.name,
        RawInput::Lto(unit) => unit.name,
        RawInput::Member(unit) => unit.name,
        RawInput::Dso(_) => return None,
    };
    Some((name.as_ptr() as usize, name.len()))
}
