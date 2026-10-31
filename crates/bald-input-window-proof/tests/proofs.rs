use bald_elf_types::{Arch, R_X86_64_64, R_X86_64_SIZE64, SHF_ALLOC, SHF_EXECINSTR, SHF_WRITE};
use bald_input_window_proof::{ProofInput, WindowProofs, finish, record};

struct Fixture {
    body: Vec<u8>,
    records: Vec<u8>,
    windows: Vec<(usize, usize)>,
}
impl Fixture {
    fn new(count: usize) -> Self {
        let windows: Vec<_> = (0..count).map(|i| (7 + i * 17, 15 + i * 17)).collect();
        let mut body = vec![0x55; 24 + count * 17];
        for &(lo, hi) in &windows {
            body[lo..hi].fill(0);
        }
        let records = windows
            .iter()
            .flat_map(|&(lo, _)| [lo as u64, u64::from(R_X86_64_64), 3])
            .flat_map(u64::to_le_bytes)
            .collect();
        Self {
            body,
            records,
            windows,
        }
    }
    fn encode(&self, section: usize) -> Vec<u8> {
        let mut entries = Vec::new();
        record(&mut entries, self.input(section));
        finish(entries)
    }
    fn input(&self, section: usize) -> ProofInput<'_> {
        ProofInput {
            section,
            arch: Arch::X86_64,
            flags: SHF_ALLOC | SHF_WRITE,
            body: &self.body,
            records: &self.records,
            windows: &self.windows,
            winhash: 0x1234_5678,
        }
    }
}

#[test]
fn every_table_byte_and_every_window_byte_binds_the_immutable_hash() {
    let fixture = Fixture::new(513);
    let encoded = fixture.encode(2);
    assert_eq!(encoded.len(), 80);
    let (prefix, proofs) = WindowProofs::split(&encoded, 3).unwrap();
    assert!(prefix.is_empty());
    let hit = |body: &[u8], records: &[u8]| {
        proofs.probe(2, Arch::X86_64, SHF_ALLOC | SHF_WRITE, body, records)
    };
    let result = hit(&fixture.body, &fixture.records).unwrap();
    assert_eq!(
        result
            .windows
            .view()
            .iter()
            .map(|w| (w.start, w.end))
            .collect::<Vec<_>>(),
        fixture.windows
    );
    assert_eq!(result.winhash, 0x1234_5678);
    assert!(!result.size_relocations);
    for &(lo, _) in &fixture.windows {
        for byte in 0..8 {
            let mut changed = fixture.body.clone();
            changed[lo + byte] ^= 1;
            assert!(hit(&changed, &fixture.records).is_none());
        }
    }
    for byte in 0..fixture.records.len() {
        let mut changed = fixture.records.clone();
        changed[byte] ^= 1;
        assert!(hit(&fixture.body, &changed).is_none());
    }
    let mut gaps = fixture.body.clone();
    for (at, byte) in gaps.iter_mut().enumerate() {
        if !fixture
            .windows
            .iter()
            .any(|&(lo, hi)| (lo..hi).contains(&at))
        {
            *byte ^= 1;
        }
    }
    assert!(hit(&gaps, &fixture.records).is_some());
    let mut changed = fixture.body.clone();
    for &(lo, hi) in &fixture.windows {
        changed[lo..hi].fill(1);
    }
    assert!(hit(&changed, &fixture.records).is_none());
    // Reverting after a patch that refreshed another hash returns this proof's original hash.
    assert_eq!(
        hit(&fixture.body, &fixture.records).unwrap().winhash,
        0x1234_5678
    );
    assert!(hit(&fixture.body[..fixture.body.len() - 1], &fixture.records).is_none());
    assert!(hit(&fixture.body, &fixture.records[..fixture.records.len() - 1]).is_none());
    assert!(
        proofs
            .probe(
                1,
                Arch::X86_64,
                SHF_ALLOC | SHF_WRITE,
                &fixture.body,
                &fixture.records
            )
            .is_none()
    );
    assert!(
        proofs
            .probe(
                2,
                Arch::Aarch64,
                SHF_ALLOC | SHF_WRITE,
                &fixture.body,
                &fixture.records
            )
            .is_none()
    );
    assert!(
        proofs
            .probe(2, Arch::X86_64, SHF_ALLOC, &fixture.body, &fixture.records)
            .is_none()
    );
}

#[test]
fn size_dependencies_are_recorded_from_every_relocation_not_the_window_count() {
    let mut fixture = Fixture::new(64);
    let at = fixture.records.len() - 16;
    fixture.records[at..at + 4].copy_from_slice(&R_X86_64_SIZE64.to_le_bytes());
    let bytes = fixture.encode(0);
    let (_, proofs) = WindowProofs::split(&bytes, 1).unwrap();
    assert!(
        proofs
            .probe(
                0,
                Arch::X86_64,
                SHF_ALLOC | SHF_WRITE,
                &fixture.body,
                &fixture.records
            )
            .unwrap()
            .size_relocations
    );
}

#[test]
fn ineligible_geometry_values_targets_and_small_tables_record_nothing() {
    for count in [0, 1, 8, 63] {
        assert!(Fixture::new(count).encode(0).is_empty());
    }
    let mut fixture = Fixture::new(64);
    fixture.body[fixture.windows[63].0] = 1;
    assert!(fixture.encode(0).is_empty());
    fixture.body[fixture.windows[63].0] = 0;
    fixture.windows[63].1 -= 1;
    assert!(fixture.encode(0).is_empty());
    fixture.windows[63].1 += 1;
    fixture.windows[63].0 -= 1;
    assert!(fixture.encode(0).is_empty());
    let fixture = Fixture::new(64);
    for (arch, flags) in [
        (Arch::Aarch64, SHF_ALLOC),
        (Arch::X86_64, 0),
        (Arch::X86_64, SHF_ALLOC | SHF_EXECINSTR),
    ] {
        let mut entries = Vec::new();
        record(
            &mut entries,
            ProofInput {
                arch,
                flags,
                ..fixture.input(0)
            },
        );
        assert!(finish(entries).is_empty());
    }
}

#[test]
fn malformed_counts_overlaps_and_indices_are_rejected_without_allocating_windows() {
    let fixture = Fixture::new(64);
    let encoded = fixture.encode(0);
    for len in 0..encoded.len() {
        assert!(WindowProofs::split(&encoded[..len], 1).is_none());
    }
    for (at, value) in [
        (0, 1),
        (4, 0),
        (8, u32::MAX),
        (12, 8),
        (16, 0),
        (16, u32::MAX),
        (20, 0),
    ] {
        let mut bad = encoded.clone();
        bad[at..at + 4].copy_from_slice(&value.to_le_bytes());
        assert!(
            WindowProofs::split(&bad, 1).is_none(),
            "offset={at}, value={value}"
        );
    }
    let mut bad = encoded.clone();
    bad[64..72].copy_from_slice(&u64::MAX.to_le_bytes());
    assert!(WindowProofs::split(&bad, 1).is_none());
    let mut duplicates = encoded[..64].to_vec();
    duplicates.extend_from_slice(&encoded[..64]);
    assert!(WindowProofs::split(&finish(duplicates), 1).is_none());
    let mut entries = Vec::new();
    for section in 0..65 {
        record(&mut entries, fixture.input(section));
    }
    assert_eq!(entries.len(), 64 * 64);
    let finished = finish(entries);
    let (_, proofs) = WindowProofs::split(&finished, 65).unwrap();
    assert!(
        proofs
            .probe(
                64,
                Arch::X86_64,
                SHF_ALLOC | SHF_WRITE,
                &fixture.body,
                &fixture.records
            )
            .is_none()
    );
}

#[test]
fn uniform_nonzero_words_are_proved_without_assuming_rela_fields_are_zero() {
    let mut fixture = Fixture::new(64);
    for &(start, end) in &fixture.windows {
        fixture.body[start..end].copy_from_slice(&0xf0e1_d2c3_b4a5_9687u64.to_le_bytes());
    }
    let bytes = fixture.encode(0);
    let (_, proofs) = WindowProofs::split(&bytes, 1).unwrap();
    let reused = proofs
        .probe(
            0,
            Arch::X86_64,
            SHF_ALLOC | SHF_WRITE,
            &fixture.body,
            &fixture.records,
        )
        .unwrap();
    assert_eq!(
        reused
            .windows
            .view()
            .iter()
            .map(|w| (w.start, w.end))
            .collect::<Vec<_>>(),
        fixture.windows
    );
    assert_eq!(reused.winhash, 0x1234_5678);
}
