//! Assembler-temporary label vocabulary shared by final and partial links.
#[inline]
pub fn assembler_local(name: &[u8], lld: bool) -> bool {
    if lld {
        return name.starts_with(b".L");
    }
    match name {
        [b'.', b'L' | b'.', ..] => true,
        [b'_', b'.', b'L', b'_', ..] => true,
        [b'L', digit, 1, ..] => digit.is_ascii_digit(),
        _ => false,
    }
}
