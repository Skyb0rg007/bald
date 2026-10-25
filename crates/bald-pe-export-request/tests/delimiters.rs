mod reference;
use bald_pe_export_request::parse_export;

fn compare(value: &[u8]) {
    let actual = parse_export(value, "audit").map_err(|error| format!("{error:#}"));
    let expected = reference::parse_export(value, "audit").map_err(|error| format!("{error:#}"));
    assert_eq!(actual, expected, "{value:?}");
}

#[test]
fn delimiter_order_invalid_utf8_and_errors_match_frozen_parser() {
    const ALPHABET: [u8; 6] = [b'a', b',', b'=', b'.', b'@', 0xff];
    for length in 0..=6 {
        let mut input = vec![0; length];
        for mut bits in 0..ALPHABET.len().pow(length as u32) {
            for byte in &mut input {
                *byte = ALPHABET[bits % ALPHABET.len()];
                bits /= ALPHABET.len();
            }
            compare(&input);
        }
    }
}

#[test]
fn long_names_delimiters_and_options_match_at_search_boundaries() {
    for length in [0, 1, 7, 15, 16, 31, 32, 63, 64, 127, 128, 255, 256, 1023] {
        let name = "n".repeat(length);
        for suffix in [
            "",
            "=local",
            "=MODULE.target",
            "=MODULE.",
            "=.target",
            "==local",
            ",@17",
            ",@0x10000",
            ",DATA,NONAME,PRIVATE",
            ",==imported,EXPORTAS,listed",
            ",,DATA",
            ",EXPORTAS,listed,extra",
        ] {
            compare(format!("{name}{suffix}").as_bytes());
        }
    }
}
