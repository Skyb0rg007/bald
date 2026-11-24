use super::{NAME, custom_name, padded, reserve, sections};

fn section(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id, payload.len() as u8];
    out.extend_from_slice(payload);
    out
}

fn custom(name: &str, contents: &[u8]) -> Vec<u8> {
    let mut payload = vec![name.len() as u8];
    payload.extend(name.as_bytes());
    payload.extend_from_slice(contents);
    section(0, &payload)
}

#[test]
fn room_follows_the_prefix_code_data_and_debug_sections() {
    let mut image = b"\0asm\x01\0\0\0".to_vec();
    image.extend(section(1, &[1, 0x60, 0, 0]));
    image.extend(section(3, &[1, 0]));
    image.extend(section(10, &[1, 2, 0, 0x0b]));
    image.extend(section(11, &[0]));
    image.extend(custom(".debug_info", &[7; 9]));
    image.extend(custom(".debug_line", &[8; 3]));
    image.extend(custom("name", &[1, 2]));
    let reserved = reserve(&image).unwrap();
    let kinds: Vec<String> = sections(&reserved)
        .unwrap()
        .into_iter()
        .map(|s| match s.id {
            0 => String::from_utf8(custom_name(&reserved, s).unwrap().0.to_vec()).unwrap(),
            id => id.to_string(),
        })
        .collect();
    assert_eq!(kinds, ["1", "3", NAME, "10", NAME, "11", NAME, ".debug_info", NAME, ".debug_line", NAME, "name"]);
    // CODE keeps its payload, count and bodies, behind a padded size.
    let code = sections(&reserved).unwrap().into_iter().find(|s| s.id == 10).unwrap();
    assert_eq!(&reserved[code.start + 1..code.payload], &padded(4));
    assert_eq!(&reserved[code.payload..code.end], &[1, 2, 0, 0x0b]);
    // An image with room is left alone.
    assert!(reserve(&reserved).is_none());
}

#[test]
fn padded_leb_decodes_to_its_value() {
    for value in [0u32, 1, 127, 128, 1 << 21, u32::MAX >> 4] {
        let bytes = padded(value);
        let mut at = 0;
        assert_eq!(super::uleb(&bytes, &mut at), Some(u64::from(value)));
        assert_eq!(at, 5);
    }
}

#[test]
fn code_and_its_room_take_a_stepped_span() {
    for len in [1usize, 4 << 10, 1 << 20, 10_285_985, 1 << 30] {
        let span = super::code_span(len);
        assert!(span >= len + len / 4 + (64 << 10), "{len}: {span}");
        assert!(span <= 2 * (len + len / 4 + (64 << 10)), "{len}: {span}");
        assert_eq!(super::code_room(len) + len + super::FRAMING, span);
    }
    // Growth within a step keeps the span.
    assert_eq!(super::code_span(10_285_985), super::code_span(10_285_985 + 1000));
}
