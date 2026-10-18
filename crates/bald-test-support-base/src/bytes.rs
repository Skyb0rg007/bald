//! Hand-written binary fixture fields, independent of production codecs.

pub fn write_word(bytes: &mut [u8], at: usize, width: usize, value: u64, big: bool) {
    let value = if big {
        value.to_be_bytes()
    } else {
        value.to_le_bytes()
    };
    bytes[at..at + width].copy_from_slice(if big {
        &value[8 - width..]
    } else {
        &value[..width]
    });
}
