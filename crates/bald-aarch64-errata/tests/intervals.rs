use bald_aarch64_errata::{scan_835769, scan_843419};

#[test]
fn malformed_and_extreme_code_intervals_are_empty() {
    let bytes = [0u8; 16];
    for start in [17, 1024, usize::MAX - 7, usize::MAX] {
        for end in [0, 16, usize::MAX] {
            scan_835769(&bytes, start, end, |_| panic!("outside code"));
            scan_843419(&bytes, 0xff8, start, end, |_, _| panic!("outside code"));
        }
    }
}

#[test]
fn complete_windows_cannot_cross_code_data_boundaries() {
    let mut bytes = Vec::new();
    for word in [0xf940_03e5u32, 0x9b03_1040] {
        bytes.extend(word.to_le_bytes());
    }
    let mut found = Vec::new();
    scan_835769(&bytes, 0, 8, |at| found.push(at));
    assert_eq!(found, [4]);
    for boundary in 1..8 {
        scan_835769(&bytes, 0, boundary, |_| panic!("crossed code end"));
        scan_835769(&bytes, boundary, 8, |_| panic!("borrowed previous word"));
    }
    bytes.clear();
    for word in [0x9000_0000u32, 0xf940_0021, 0xf940_0002, 0xd503_201f] {
        bytes.extend(word.to_le_bytes());
    }
    for address in [0xff8, 0xffc] {
        let mut found = Vec::new();
        scan_843419(&bytes, address, 0, 12, |a, b| found.push((a, b)));
        assert_eq!(found, [(0, 8)]);
        for end in 0..12 {
            scan_843419(&bytes, address, 0, end, |_, _| panic!("short window {end}"));
        }
        for boundary in 4..12 {
            scan_843419(&bytes, address, boundary, 16, |_, _| {
                panic!("borrowed a data word")
            });
        }
    }
}
