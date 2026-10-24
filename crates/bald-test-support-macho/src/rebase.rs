//! Independent classic dyld 64-bit pointer rebase interpreter for tests and benches.
pub fn actions(bytes: &[u8]) -> Vec<(u8, u64)> {
    fn uleb(bytes: &[u8], at: &mut usize) -> u64 {
        let mut value = 0;
        for shift in (0..70).step_by(7) {
            let byte = bytes[*at];
            *at += 1;
            value |= u64::from(byte & 127) << shift;
            if byte & 128 == 0 {
                return value;
            }
        }
        panic!("unterminated rebase ULEB");
    }
    let (mut at, mut segment, mut offset) = (0, 0, 0u64);
    let mut out = Vec::new();
    let mut pointer = false;
    while at < bytes.len() {
        let byte = bytes[at];
        at += 1;
        let imm = byte & 15;
        let (count, skip) = match byte & 0xf0 {
            0x00 => {
                assert!(bytes[at..].iter().all(|&b| b == 0));
                break;
            }
            0x10 => {
                assert_eq!(imm, 1, "expected pointer rebase type");
                pointer = true;
                continue;
            }
            0x20 => {
                segment = imm;
                offset = uleb(bytes, &mut at);
                continue;
            }
            0x30 => {
                offset = offset.wrapping_add(uleb(bytes, &mut at));
                continue;
            }
            0x40 => {
                offset = offset.wrapping_add(u64::from(imm) * 8);
                continue;
            }
            0x50 => (u64::from(imm), 0),
            0x60 => (uleb(bytes, &mut at), 0),
            0x70 => (1, uleb(bytes, &mut at)),
            0x80 => (uleb(bytes, &mut at), uleb(bytes, &mut at)),
            _ => panic!("unknown rebase opcode {byte:#x}"),
        };
        assert!(pointer, "missing pointer rebase type");
        for _ in 0..count {
            out.push((segment, offset));
            offset = offset.wrapping_add(8).wrapping_add(skip);
        }
    }
    out
}
