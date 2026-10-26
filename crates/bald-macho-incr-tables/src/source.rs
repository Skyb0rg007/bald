//! Stable inspected plain data can bypass the relocation scratch image.
use bald_macho_input::MachoObject;
pub(crate) fn bytes(
    object: &MachoObject<'static>,
    atom: usize,
    inputs: &[&'static [u8]],
) -> Option<&'static [u8]> {
    let section = &object.sections[atom];
    if !bald_macho_incr_data::direct_section(object, section) {
        return None;
    }
    let data: &'static [u8] = object.data;
    let at = section.offset as usize;
    let bytes = data.get(at..at.checked_add(usize::try_from(section.size).ok()?)?)?;
    let start = bytes.as_ptr() as usize;
    let end = start.checked_add(bytes.len())?;
    inputs
        .iter()
        .any(|input| {
            let first = input.as_ptr() as usize;
            first <= start
                && first
                    .checked_add(input.len())
                    .is_some_and(|last| end <= last)
        })
        .then_some(bytes)
}
