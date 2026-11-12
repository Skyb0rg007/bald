//! Unchanged-member proofs without any re-placed output geometry.
use bald_elf_replace_state::State;
use bald_input_cache_format::{CacheHeader, CacheOutputIdentity, Loaded};
use bald_input_cache_state::CacheCommit;
use bald_input_fingerprint::probe_hash;
use std::io::{Read as _, Write as _};
use std::path::{Path, PathBuf};
const LIMIT: u64 = 8 << 20;

/// Carry matching member proofs across a successfully committed ordinary
/// null link. The loaded identity still names the proven pre-commit output;
/// a patch or full link must never rebind these proofs to its changed bytes.
pub fn preserve_null(cache: CacheCommit<'_>) {
    if let Some(loaded) = cache.read().loaded()
        && let Some(path) = cache.cache_path()
    {
        let members = load(path, loaded);
        if !members.is_empty() {
            save(cache, loaded, &members);
        }
    }
}

fn path(cache: &Path) -> PathBuf {
    bald_input_cache_io::side_file(cache, ".elf-verified")
}
fn scope(generation: [u8; 16], output: CacheOutputIdentity) -> Vec<u8> {
    let mut bytes = b"BALDEV\0\x01".to_vec();
    bytes.extend_from_slice(&generation);
    bytes.extend_from_slice(CacheHeader::output_identity_patch(output).bytes());
    bytes
}
fn decode(data: &[u8], generation: [u8; 16], output: CacheOutputIdentity) -> Option<Vec<(String, u64)>> {
    let end = data.len().checked_sub(8)?;
    let (payload, check) = data.split_at(end);
    if probe_hash(payload).to_le_bytes() != check {
        return None;
    }
    let tag = scope(generation, output);
    let state = State::decode(payload.strip_prefix(tag.as_slice())?)?;
    (state.generation == generation && state.output_size == output.identity().size).then_some(state.unchanged)
}
pub(super) fn load(cache: &Path, loaded: &Loaded<'_>) -> Vec<(String, u64)> {
    let read = || {
        let file = std::fs::File::open(path(cache)).ok()?;
        let metadata = file.metadata().ok()?;
        if !metadata.is_file() || metadata.len() > LIMIT {
            return None;
        }
        let mut data = Vec::new();
        file.take(LIMIT + 1).read_to_end(&mut data).ok()?;
        (data.len() as u64 <= LIMIT).then_some(())?;
        decode(&data, loaded.generation, loaded.output())
    };
    read().unwrap_or_default()
}
/// What the full link that wrote the cache read of each archive member,
/// where it noted it: a member that hashes the same now is the one the
/// image has. Two members of one name are told apart by neither's hash.
pub(super) fn noted(cache: &Path, loaded: &Loaded<'_>) -> Vec<(String, u64)> {
    let scope = [&loaded.generation[..], CacheHeader::output_identity_patch(loaded.output()).bytes()].concat();
    let mut hashes: std::collections::HashMap<String, Option<u64>> = std::collections::HashMap::new();
    for (key, hash) in bald_input_member_hashes::load(cache, &scope) {
        let known = hashes.entry(bald_elf_replace_old::stable(&key)).or_insert(Some(hash));
        *known = known.filter(|&known| known == hash);
    }
    hashes.into_iter().filter_map(|(key, hash)| Some((key, hash?))).collect()
}

#[test]
fn ledgers_bind_generation_output_and_every_encoded_byte() {
    let output = CacheOutputIdentity::new(
        bald_input_name::MetadataIdentity { size: 4096, mtime_ns: 123, inode: 45, device: 6 },
        789,
    );
    let state = State {
        generation: [7; 16],
        output_size: 4096,
        unchanged: vec![("lib.a(member.o)".into(), 12345)],
        ..State::default()
    };
    let mut data = scope(state.generation, output);
    data.extend_from_slice(&state.encode());
    data.extend_from_slice(&probe_hash(&data).to_le_bytes());
    assert_eq!(decode(&data, state.generation, output), Some(state.unchanged));
    assert!(decode(&data, [8; 16], output).is_none());
    let moved = CacheOutputIdentity::new(output.identity(), 790);
    assert!(decode(&data, [7; 16], moved).is_none());
    let resealed = output.with_digest(Some(bald_input_cache_format::OutputDigest::new(None, [3; 20])));
    assert!(decode(&data, [7; 16], resealed).is_none());
    for i in 0..data.len() {
        let mut damaged = data.clone();
        damaged[i] ^= 1;
        assert!(decode(&damaged, [7; 16], output).is_none());
        assert!(decode(&data[..i], [7; 16], output).is_none());
    }
}
pub(super) fn save(cache: CacheCommit<'_>, loaded: &Loaded<'_>, members: &[(String, u64)]) {
    let write = || -> Option<()> {
        let output = bald_fast_relink_commit::patched_identity(cache, cache.output_path()?, None)?;
        let mut data = scope(loaded.generation, output);
        data.extend_from_slice(
            &State {
                generation: loaded.generation,
                output_size: output.identity().size,
                unchanged: members.to_vec(),
                ..State::default()
            }
            .encode(),
        );
        data.extend_from_slice(&probe_hash(&data).to_le_bytes());
        if data.len() as u64 > LIMIT {
            return None;
        }
        bald_atomic_write::replace_with(&path(cache.cache_path()?), |file| file.write_all(&data)).ok()
    };
    let _ = write();
}
