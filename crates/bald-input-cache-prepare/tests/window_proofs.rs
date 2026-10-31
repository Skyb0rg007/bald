use bald_input_cache_fingerprint::{PatchBlobInputs, PatchBlobPlan, decode_patch_blob};
use bald_input_cache_types::patch_header::{
    PATCH_BLOB_HEADER_LEN, PATCH_MODE_OFFSET, PATCH_WINDOW_PROOFS,
};
use bald_input_fingerprint::{
    Fingerprint, fingerprint, fingerprint_for_cache, fingerprint_for_patch_reusing,
};
use bald_input_types::SectionId;
use std::process::Command;

fn object(sized: bool) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    let last = if sized {
        ".quad target@SIZE"
    } else {
        ".quad target"
    };
    std::fs::write(
        dir.path().join("input.s"),
        format!(".data\n.rept 64\n.quad target\n.space 8\n.endr\n{last}\n.space 8\n.fill 64,1,9\n"),
    )
    .unwrap();
    let output = Command::new("clang")
        .current_dir(dir.path())
        .args(["-c", "input.s", "-o", "input.o"])
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    std::fs::read(dir.path().join("input.o")).unwrap()
}
fn encode(fp: &Fingerprint, data: &[u8], incremental: bool) -> Vec<u8> {
    let plan = PatchBlobPlan::new(PatchBlobInputs {
        fingerprint: fp,
        jobs: &[],
        deletions: &[],
        symtab_slots: &[],
        dynsym_slots: &[],
        fde_slots: &[],
        incremental,
        data,
        has_dynsym: false,
        symtab_off: 0,
        dynsym_off: 0,
    })
    .unwrap();
    let mut bytes = vec![0; plan.encoded_len()];
    plan.encode_into(&mut bytes).unwrap();
    bytes
}
fn compare(actual: &Fingerprint, expected: &Fingerprint) {
    assert_eq!(
        (
            actual.shdr_hash,
            actual.branch_hash,
            actual.aggregate_hash,
            actual.size_relocations
        ),
        (
            expected.shdr_hash,
            expected.branch_hash,
            expected.aggregate_hash,
            expected.size_relocations
        )
    );
    for (a, b) in actual.secs.iter().zip(&expected.secs) {
        assert_eq!((a.sechash, a.winhash), (b.sechash, b.winhash));
    }
}

#[test]
fn cached_table_proofs_keep_exact_hashes_and_immutable_original_window_values() {
    for (sized, incremental) in [(false, false), (false, true), (true, false), (true, true)] {
        let bytes = object(sized);
        let fp = fingerprint_for_cache(&bytes, incremental, &|_| true, &[]).unwrap();
        assert_eq!(fp.window_proofs.len(), 80);
        let section = fp
            .secs
            .iter()
            .position(|s| s.eligible && s.rela.is_some())
            .unwrap();
        let body = fp.secs[section].body;
        let records = fp.secs[section]
            .rela
            .as_ref()
            .unwrap()
            .bytes(&bytes)
            .unwrap();
        let rela = records.as_ptr() as usize - bytes.as_ptr() as usize;
        let blob = encode(&fp, &bytes, incremental);
        assert_ne!(blob[PATCH_MODE_OFFSET] & PATCH_WINDOW_PROOFS, 0);
        let pb = decode_patch_blob(&blob).unwrap();
        if !incremental {
            let geometry = bald_input_cache_fingerprint::geometry::Ordinary::decode(&blob).unwrap();
            assert_eq!(geometry.section_size(section as u32), Some(body.len as u32));
            assert!(
                bald_input_cache_fingerprint::geometry::Ordinary::decode(&blob[..blob.len() - 1])
                    .is_none()
            );
        }
        let reference = fingerprint(&bytes).unwrap();
        let reused = fingerprint_for_patch_reusing(&bytes, &|_| false, &pb.window_proofs).unwrap();
        compare(&reused, &reference);
        assert!(
            reused.patch_windows.as_ref().unwrap()[section]
                .explicit()
                .is_none()
        );
        assert_eq!(
            reused.patch_windows.as_ref().unwrap()[section].view().len(),
            65
        );
        for at in [
            body.offset,
            body.offset + 32 * 16,
            body.offset + 64 * 16,
            rela + 8,
            rela + records.len() - 8,
        ] {
            let mut changed = bytes.clone();
            changed[at] ^= 1;
            let expected = fingerprint(&changed).unwrap();
            compare(
                &fingerprint_for_patch_reusing(&changed, &|_| false, &pb.window_proofs).unwrap(),
                &expected,
            );
        }
        let mut changed = bytes.clone();
        changed[body.offset + 64 * 16] ^= 1;
        let changed_hash = fingerprint(&changed).unwrap().secs[section].winhash;
        assert_ne!(changed_hash, reference.secs[section].winhash);
        let offset = pb
            .hash_field_offsets(SectionId::from_usize_unchecked(section))
            .unwrap()
            .relocation_window
            .unwrap();
        let mut refreshed = blob.clone();
        refreshed[offset..offset + 8].copy_from_slice(&changed_hash.to_le_bytes());
        let refreshed = decode_patch_blob(&refreshed).unwrap();
        let reverted =
            fingerprint_for_patch_reusing(&bytes, &|_| false, &refreshed.window_proofs).unwrap();
        assert_eq!(
            reverted.secs[section].winhash,
            reference.secs[section].winhash
        );
        assert_ne!(reverted.secs[section].winhash, refreshed.winhash[section]);
    }
}

#[test]
fn suffix_presence_bounds_and_legacy_snapshot_boundaries_are_checked() {
    let bytes = object(false);
    let mut fp = fingerprint_for_cache(&bytes, true, &|_| true, &[]).unwrap();
    let suffix = std::mem::take(&mut fp.window_proofs);
    let mut legacy = encode(&fp, &bytes, true);
    assert_eq!(legacy[PATCH_MODE_OFFSET] & PATCH_WINDOW_PROOFS, 0);
    legacy.extend_from_slice(&suffix);
    // A legacy snapshot's arbitrary bytes cannot opt into the new suffix format.
    let legacy_pb = decode_patch_blob(&legacy).unwrap();
    let section = fp
        .secs
        .iter()
        .position(|s| s.eligible && s.rela.is_some())
        .unwrap();
    assert!(
        legacy_pb
            .window_proofs
            .probe(
                section,
                fp.arch,
                3,
                &bytes[fp.secs[section].body.offset..][..fp.secs[section].body.len],
                fp.secs[section]
                    .rela
                    .as_ref()
                    .unwrap()
                    .bytes(&bytes)
                    .unwrap()
            )
            .is_none()
    );
    fp.window_proofs = suffix;
    let blob = encode(&fp, &bytes, true);
    for cut in 1..=16 {
        assert!(decode_patch_blob(&blob[..blob.len() - cut]).is_none());
    }
    let nsec = fp.secs.len();
    let flags = &blob[PATCH_BLOB_HEADER_LEN..PATCH_BLOB_HEADER_LEN + nsec];
    let sized = flags.iter().filter(|&&f| matches!(f & 56, 0 | 8)).count();
    let hashed = flags.iter().filter(|&&f| f & 56 == 0).count();
    let relocated = flags.iter().filter(|&&f| f & 4 != 0).count();
    let ro = PATCH_BLOB_HEADER_LEN
        + nsec.next_multiple_of(8)
        + (sized * 4).next_multiple_of(8)
        + hashed * 8
        + relocated * 8;
    let mut bad = blob.clone();
    bad[ro + section * 4..ro + section * 4 + 4]
        .copy_from_slice(&((blob.len() - 80) as u32).to_le_bytes());
    assert!(
        decode_patch_blob(&bad).is_none(),
        "snapshots must not read proof bytes"
    );
    let mut bad = blob;
    let last = bad.len() - 1;
    bad[last] ^= 1;
    assert!(decode_patch_blob(&bad).is_none());
}
