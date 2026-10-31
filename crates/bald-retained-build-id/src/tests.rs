use super::*;
use bald_input_cache_format::OutputDigest;
use std::os::unix::fs::PermissionsExt as _;

fn expected(path: &Path, at: usize, digest: [u8; 20]) -> CacheOutputIdentity {
    let md = std::fs::metadata(path).unwrap();
    CacheOutputIdentity::of(&md, metadata_identity(&md))
        .with_digest(Some(OutputDigest::new(Some(at as u64), digest)))
}
fn fixture() -> Option<(tempfile::TempDir, CacheOutputIdentity)> {
    let dir = tempfile::tempdir().unwrap();
    let output = dir.path().join("out");
    let kept = dir.path().join("kept");
    let at = bald_output_digest::DIGEST_CHUNK - 10;
    let mut bytes = vec![49; MIN_SIZE as usize];
    bytes[at..at + 20].fill(0);
    let digest = bald_output_digest::build_id_digest(&bytes);
    bytes[at..at + 20].copy_from_slice(&digest);
    std::fs::write(&output, &bytes).unwrap();
    if !supported(&File::open(&output).unwrap()) {
        return None;
    }
    std::fs::set_permissions(&output, std::fs::Permissions::from_mode(0o755)).unwrap();
    std::fs::write(&kept, bytes).unwrap();
    std::fs::set_permissions(&kept, std::fs::Permissions::from_mode(0o600)).unwrap();
    let old = std::time::SystemTime::now() - std::time::Duration::from_secs(20);
    File::open(&kept).unwrap().set_modified(old).unwrap();
    std::fs::write(
        side(&kept, ".stamp"),
        cookie(&std::fs::metadata(&kept).unwrap()),
    )
    .unwrap();
    let identity = expected(&output, at, digest);
    remember(&output, &kept, identity);
    assert_eq!(read::<36>(&side(&kept, ".digest")), record(identity));
    Some((dir, identity))
}
fn edit(path: &Path, at: u64, bytes: &[u8]) {
    File::options()
        .write(true)
        .open(path)
        .unwrap()
        .write_all_at(bytes, at)
        .unwrap();
}
fn restamp(path: &Path) {
    std::fs::write(
        side(path, ".stamp"),
        cookie(&std::fs::metadata(path).unwrap()),
    )
    .unwrap();
}
#[test]
fn complete_proof_reuses_a_pinned_snapshot_with_a_chunk_crossing_descriptor() {
    let Some((dir, id)) = fixture() else { return };
    let out = dir.path().join("out");
    let kept = dir.path().join("kept");
    let pinned = File::open(&kept).unwrap();
    let before = pinned.metadata().unwrap();
    let peer = dir.path().join("cargo");
    std::fs::hard_link(&out, &peer).unwrap();
    // Creating the Cargo peer changes source ctime, so capture its current identity.
    let id = expected(
        &out,
        id.digest().unwrap().build_id_at().unwrap() as usize,
        id.digest().unwrap().bytes(),
    );
    let peer_before = cookie(&std::fs::metadata(&peer).unwrap());
    assert!(refresh(&out, &kept, id));
    let after = std::fs::metadata(&kept).unwrap();
    assert_eq!(before.ino(), after.ino());
    assert_eq!(before.ino(), pinned.metadata().unwrap().ino());
    assert_ne!(after.ino(), std::fs::metadata(&out).unwrap().ino());
    assert_eq!(after.mode() & 0o777, 0o755);
    assert_eq!(
        after.modified().unwrap(),
        std::fs::metadata(&out).unwrap().modified().unwrap()
    );
    assert_eq!(read::<40>(&side(&kept, ".stamp")), Some(cookie(&after)));
    assert_eq!(cookie(&std::fs::metadata(&peer).unwrap()), peer_before);
    assert_eq!(std::fs::read(&out).unwrap(), std::fs::read(&kept).unwrap());
}
#[test]
fn a_different_emission_digest_rejects_without_metadata_writes() {
    let Some((dir, id)) = fixture() else { return };
    let out = dir.path().join("out");
    let kept = dir.path().join("kept");
    let before = cookie(&std::fs::metadata(&kept).unwrap());
    let stamp = std::fs::read(side(&kept, ".stamp")).unwrap();
    let wrong = id.with_digest(Some(OutputDigest::new(
        id.digest().unwrap().build_id_at(),
        [0; 20],
    )));
    assert!(!refresh(&out, &kept, wrong));
    assert_eq!(cookie(&std::fs::metadata(&kept).unwrap()), before);
    assert_eq!(std::fs::read(side(&kept, ".stamp")).unwrap(), stamp);
    assert_eq!(read::<36>(&side(&kept, ".digest")), record(id));
}
#[test]
fn forged_positive_hint_and_unchanged_id_do_not_certify_changed_payload() {
    let Some((dir, id)) = fixture() else { return };
    let kept = dir.path().join("kept");
    let out = dir.path().join("out");
    edit(&kept, MIN_SIZE / 2, b"x");
    restamp(&kept);
    std::fs::write(side(&kept, ".digest"), record(id).unwrap()).unwrap();
    assert!(!refresh(&out, &kept, id));
    assert!(!side(&kept, ".stamp").exists());
}
#[test]
fn the_descriptor_itself_is_checked_on_both_sides_of_a_digest_chunk() {
    for delta in [0, 19] {
        let Some((dir, id)) = fixture() else { return };
        let kept = dir.path().join("kept");
        let digest = id.digest().unwrap();
        let at = digest.build_id_at().unwrap() + delta;
        edit(&kept, at, &[digest.bytes()[delta as usize] ^ 1]);
        restamp(&kept);
        assert!(!refresh(&dir.path().join("out"), &kept, id));
    }
}
#[test]
fn posthash_edit_restored_mtime_truncation_and_path_replacement_cannot_be_sealed() {
    for action in 0..3 {
        let Some((dir, id)) = fixture() else { return };
        let kept = dir.path().join("kept");
        let source = File::open(dir.path().join("out")).unwrap();
        let snapshot = File::open(&kept).unwrap();
        snapshot
            .set_permissions(source.metadata().unwrap().permissions())
            .unwrap();
        snapshot
            .set_modified(source.metadata().unwrap().modified().unwrap())
            .unwrap();
        let stable = cookie(&snapshot.metadata().unwrap());
        assert_eq!(
            hash(&snapshot, MIN_SIZE, id.digest().unwrap()),
            Some(id.digest().unwrap().bytes())
        );
        let mtime = snapshot.metadata().unwrap().modified().unwrap();
        match action {
            0 => {
                edit(&kept, MIN_SIZE / 2, b"x");
                snapshot.set_modified(mtime).unwrap();
            }
            1 => File::options()
                .write(true)
                .open(&kept)
                .unwrap()
                .set_len(1)
                .unwrap(),
            _ => {
                let replacement = dir.path().join("other");
                std::fs::copy(&kept, &replacement).unwrap();
                File::open(&replacement)
                    .unwrap()
                    .set_modified(mtime)
                    .unwrap();
                std::fs::rename(replacement, &kept).unwrap();
            }
        }
        assert!(seal(&source, &snapshot, id, stable, &kept).is_none());
    }
}
#[test]
fn changed_source_truncated_hint_and_shared_or_symlinked_snapshot_decline() {
    for action in 0..5 {
        let Some((dir, id)) = fixture() else { return };
        let out = dir.path().join("out");
        let kept = dir.path().join("kept");
        match action {
            0 => edit(&out, MIN_SIZE / 2, b"x"),
            1 => std::fs::write(side(&kept, ".digest"), [0; 35]).unwrap(),
            2 => {
                std::fs::hard_link(&kept, dir.path().join("peer")).unwrap();
                restamp(&kept);
            }
            3 => {
                std::fs::rename(&kept, dir.path().join("real")).unwrap();
                std::os::unix::fs::symlink(dir.path().join("real"), &kept).unwrap();
            }
            _ => {
                edit(&out, id.digest().unwrap().build_id_at().unwrap(), b"x");
            }
        }
        let checked = if action == 4 {
            expected(
                &out,
                id.digest().unwrap().build_id_at().unwrap() as usize,
                id.digest().unwrap().bytes(),
            )
        } else {
            id
        };
        assert!(!refresh(&out, &kept, checked));
    }
}
