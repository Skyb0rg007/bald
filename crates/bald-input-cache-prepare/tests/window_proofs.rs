use bald_input_cache_fingerprint::{PatchBlobInputs, PatchBlobPlan, decode_patch_blob};
use bald_input_cache_types::patch_header::{
    PATCH_BLOB_HEADER_LEN, PATCH_MODE_OFFSET, PATCH_WINDOW_PROOFS,
};
use bald_input_fingerprint::{
    Fingerprint, fingerprint, fingerprint_for_cache, fingerprint_for_patch_reusing,
};
use bald_input_types::SectionId;
use std::process::Command;

fn object_width(sized: bool, width: usize) -> Vec<u8> {
    let directive = if width == 4 { ".long" } else { ".quad" };
    let field = if width == 4 { "target - ." } else { "target" };
    let last = if sized {
        format!("{directive} target@SIZE")
    } else {
        format!("{directive} {field}")
    };
    assemble(&format!(
        ".data\n.rept 64\n{directive} {field}\n.space 8\n.endr\n{last}\n.space 8\n.fill 64,1,9\n"
    ))
}
fn assemble(source: &str) -> Vec<u8> {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("input.s"), source).unwrap();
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

// ELF section order is arbitrary. Keep the null header fixed, remapping the
// symbol and relocation references along with each other header.
fn reordered(mut bytes: Vec<u8>, order: u8) -> Vec<u8> {
    let original = bytes.clone();
    let u16_at = |at| u16::from_le_bytes(original[at..at + 2].try_into().unwrap()) as usize;
    let u32_at = |at| u32::from_le_bytes(original[at..at + 4].try_into().unwrap()) as usize;
    let u64_at = |at| u64::from_le_bytes(original[at..at + 8].try_into().unwrap()) as usize;
    let (table, count) = (u64_at(40), u16_at(60));
    let mut old_indices: Vec<_> = (0..count).collect();
    if order == 1 {
        old_indices[1..].reverse();
    } else if order == 2 {
        old_indices[1..].sort_by_key(|&i| (u32_at(table + i * 64 + 4) == 4, i));
    }
    let mut new_indices = vec![0; count];
    for (new, &old) in old_indices.iter().enumerate() {
        new_indices[old] = new;
    }
    bytes[62..64].copy_from_slice(&(new_indices[u16_at(62)] as u16).to_le_bytes());
    for (new, &old) in old_indices.iter().enumerate() {
        let (from, to) = (table + old * 64, table + new * 64);
        bytes[to..to + 64].copy_from_slice(&original[from..from + 64]);
        let link = u32_at(from + 40);
        if link != 0 {
            bytes[to + 40..to + 44].copy_from_slice(&(new_indices[link] as u32).to_le_bytes());
        }
        let kind = u32_at(from + 4);
        if kind == 4 {
            let target = new_indices[u32_at(from + 44)];
            bytes[to + 44..to + 48].copy_from_slice(&(target as u32).to_le_bytes());
        } else if kind == 2 {
            let (offset, len) = (u64_at(from + 24), u64_at(from + 32));
            for at in (offset..offset + len).step_by(24) {
                let index = u16_at(at + 6);
                if index != 0 && index < count {
                    bytes[at + 6..at + 8]
                        .copy_from_slice(&(new_indices[index] as u16).to_le_bytes());
                }
            }
        }
    }
    bytes
}

#[test]
fn verified_table_digests_keep_every_section_hash_for_arbitrary_section_orders() {
    for width in [4, 8] {
        let field = if width == 4 {
            ".long target+7 - ."
        } else {
            ".quad target+7"
        };
        let assembly = format!(
            ".section .data.a,\"aw\"\n.rept 65\n.quad target\n.space 8\n.endr\n\
        .section .data.b,\"aw\"\n.rept 65\n{field}\n.space 8\n.endr\n\
        .section .rodata.digest,\"a\"\n.fill 1560,1,83\n"
        );
        let base = assemble(&assembly);
        for order in 0..3 {
            let bytes = reordered(base.clone(), order);
            for incremental in [false, true] {
                let fp = fingerprint_for_cache(&bytes, incremental, &|_| true, &[]).unwrap();
                assert_eq!(fp.window_proofs.len(), 144);
                let blob = encode(&fp, &bytes, incremental);
                let cached = decode_patch_blob(&blob).unwrap();
                let expected = fingerprint(&bytes).unwrap();
                compare(
                    &fingerprint_for_patch_reusing(&bytes, &|_| false, &cached.window_proofs)
                        .unwrap(),
                    &expected,
                );
                for sec in fp.secs.iter().filter(|sec| sec.rela.is_some()) {
                    let records = sec.rela.as_ref().unwrap().bytes(&bytes).unwrap();
                    let offset = records.as_ptr() as usize - bytes.as_ptr() as usize;
                    for at in [offset + 16, offset + records.len() - 1, sec.body.offset] {
                        let mut changed = bytes.clone();
                        changed[at] ^= 1;
                        compare(
                            &fingerprint_for_patch_reusing(
                                &changed,
                                &|_| false,
                                &cached.window_proofs,
                            )
                            .unwrap(),
                            &fingerprint(&changed).unwrap(),
                        );
                    }
                }
            }
        }
    }
}

#[test]
fn cached_table_proofs_keep_exact_hashes_and_immutable_original_window_values() {
    for width in [4, 8] {
        for (sized, incremental) in [(false, false), (false, true), (true, false), (true, true)] {
            let bytes = object_width(sized, width);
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
                let geometry =
                    bald_input_cache_fingerprint::geometry::Ordinary::decode(&blob).unwrap();
                assert_eq!(geometry.section_size(section as u32), Some(body.len as u32));
                assert!(
                    bald_input_cache_fingerprint::geometry::Ordinary::decode(
                        &blob[..blob.len() - 1]
                    )
                    .is_none()
                );
            }
            let reference = fingerprint(&bytes).unwrap();
            let reused =
                fingerprint_for_patch_reusing(&bytes, &|_| false, &pb.window_proofs).unwrap();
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
                body.offset + 32 * (width + 8),
                body.offset + 64 * (width + 8),
                rela + 8,
                rela + records.len() - 8,
            ] {
                let mut changed = bytes.clone();
                changed[at] ^= 1;
                let expected = fingerprint(&changed).unwrap();
                compare(
                    &fingerprint_for_patch_reusing(&changed, &|_| false, &pb.window_proofs)
                        .unwrap(),
                    &expected,
                );
            }
            let mut changed = bytes.clone();
            changed[body.offset + 64 * (width + 8)] ^= 1;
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
                fingerprint_for_patch_reusing(&bytes, &|_| false, &refreshed.window_proofs)
                    .unwrap();
            assert_eq!(
                reverted.secs[section].winhash,
                reference.secs[section].winhash
            );
            assert_ne!(reverted.secs[section].winhash, refreshed.winhash[section]);
        }
    }
}

#[test]
fn suffix_presence_bounds_and_legacy_snapshot_boundaries_are_checked() {
    for width in [4, 8] {
        let bytes = object_width(false, width);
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
}
