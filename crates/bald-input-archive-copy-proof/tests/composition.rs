use bald_input_archive_copy_proof::Proof;
use bald_input_fingerprint::{archive, probe_hash};
use std::ops::Range;

fn fixture(size: usize, bsd: bool) -> (Vec<u8>, Range<usize>, Range<usize>) {
    let header = |name: &str, len| format!("{name:<16}{:<12}{:<6}{:<6}{:<8}{len:<10}`\n", 0, 0, 0, "100644");
    let mut data = b"!<arch>\n".to_vec();
    data.extend_from_slice(header("/", 16).as_bytes());
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&84u32.to_be_bytes());
    data.extend_from_slice(b"payload\0");
    let name = if bsd { b"member.o\0\0\0\0\0\0\0\0".as_slice() } else { b"" };
    data.extend_from_slice(header(if bsd { "#1/16" } else { "member.o/" }, size + 128 + name.len()).as_bytes());
    let start = data.len();
    data.extend_from_slice(name);
    data.extend_from_slice(&[1; 64]);
    let body = data.len()..data.len() + size;
    data.extend((0..size).map(|index| index.wrapping_mul(37).rotate_left(3) as u8));
    data.extend_from_slice(&[2; 64]);
    let member = start..data.len();
    if !data.len().is_multiple_of(2) {
        data.push(b'\n');
    }
    data.extend_from_slice(header("tail.o/", 17).as_bytes());
    data.extend_from_slice(&[3; 17]);
    data.push(b'\n');
    (data, body, member)
}

fn fold(wide: u128) -> u64 {
    let hash = wide as u64 ^ (wide >> 64) as u64;
    if hash == 0 { 1 } else { hash }
}

#[test]
fn copied_members_finish_the_exact_captured_composition_after_input_changes() {
    for size in [(4 << 20) + 113, (6 << 20) + 129] {
        for bsd in [false, true] {
            let (mut data, body, member) = fixture(size, bsd);
            let snapshot = data.clone();
            let expected = probe_hash(&snapshot);
            let copied_member = twox_hash::XxHash3_128::oneshot(&snapshot[member.clone()]);
            let proof = Proof::capture(&data, &body, 64).expect("bounded physical member");
            assert_eq!(proof.range(), member);
            // Publication follows the bytes actually copied, even after the
            // mapped input's headers, other members and body have changed.
            data[20] ^= 0x11;
            data[68] ^= 0x22;
            data[body.start + 128] ^= 0x44;
            let hash = proof.finish(&data, copied_member);
            assert_eq!(hash, expected);
            let members = archive::members(&data, hash).expect("copied view's memo");
            assert_eq!(members.len(), 3);
            assert_eq!(members[1], (member.start, member.len(), fold(copied_member)));
            for &(at, len, of) in members.iter() {
                assert_eq!(of, probe_hash(&snapshot[at..at + len]));
            }
            assert_ne!(hash, probe_hash(&data));
        }
    }
}

#[test]
fn only_a_whole_raw_member_with_the_required_suffix_can_be_fused() {
    let (data, body, member) = fixture((4 << 20) + 113, false);
    assert!(Proof::capture(&data, &body, 65).is_none());
    assert!(Proof::capture(&data, &(member.start - 1..body.end), 64).is_none());
    assert!(Proof::capture(&data, &(body.start..data.len() + 1), 0).is_none());
    assert!(Proof::capture(&data, &(body.end..body.start), 0).is_none());
    assert!(Proof::capture(&data[..data.len() - 1], &body, 64).is_none());
}
