use bald_coff::CoffObject;
use bald_coff_types::SymbolId;
use bald_env::CacheMode;
use bald_input_cache_state::{CacheHandles, open_for_output};
use bald_input_storage::LinkStorage;
use bald_pe_incr_weak_frontier::source::{Candidate, Source};
use bald_pe_incr_weak_frontier::{Group, Policy, initial_choice_with_policy, order, record, record_with_policy};
use bald_pe_weak::{Alias, Selection};
use bald_relink_reuse::Session;
use std::path::Path;
use std::sync::Arc;

fn session(dir: &Path) -> Arc<Session> {
    let storage = LinkStorage::new();
    let state =
        open_for_output(&storage, &CacheMode::Path(dir.join("cache")), &dir.join("out"), 1, 1, 0, true).unwrap();
    Session::open_proven(CacheHandles::new(Some(&state)).commit().read(), "weak-frontier-test").unwrap()
}
fn candidate(owner: u32, value: u32, public: bool) -> Candidate {
    Candidate { owner, symbol: 1, target: 0, fallback: u128::from(owner), public, source: Source::Absolute(value) }
}
fn spelling(owner: u32) -> [u8; 8] {
    format!("f{owner:07}").as_bytes().try_into().unwrap()
}
fn object(row: Candidate, weak: bool) -> Vec<u8> {
    let mut bytes = vec![0; 20];
    bytes[..2].copy_from_slice(&0x8664u16.to_le_bytes());
    bytes[8..12].copy_from_slice(&20u32.to_le_bytes());
    bytes[12..16].copy_from_slice(&(if weak { 2u32 } else { 1 }).to_le_bytes());
    let mut target = [0; 18];
    target[..8].copy_from_slice(&spelling(row.owner));
    let Source::Absolute(value) = row.source else { unreachable!() };
    target[8..12].copy_from_slice(&value.to_le_bytes());
    target[12..14].copy_from_slice(&(-1i16).to_le_bytes());
    target[16] = if row.public { 2 } else { 3 };
    bytes.extend_from_slice(&target);
    if weak {
        let mut alias = [0; 18];
        alias[..4].copy_from_slice(b"weak");
        alias[16] = 105;
        bytes.extend_from_slice(&alias);
    }
    bytes.extend_from_slice(&4u32.to_le_bytes());
    bytes
}
fn full_choice(rows: &[(u128, Candidate)], prefer: bool, strong: Option<u32>) -> Option<u32> {
    full_choice_policy(rows, if prefer { Policy::PreferNonzero } else { Policy::First }, strong)
}
fn full_choice_policy(rows: &[(u128, Candidate)], policy: Policy, strong: Option<u32>) -> Option<u32> {
    let prefer = policy == Policy::PreferNonzero;
    let mut rows = rows.to_vec();
    rows.sort_by_key(|row| row.0);
    let mut buffers = Vec::new();
    if let Some(owner) = strong {
        buffers.push(object(candidate(owner, 13, true), false));
    }
    buffers.extend(rows.iter().map(|(_, row)| object(*row, true)));
    let objects: Vec<_> =
        buffers.iter().enumerate().map(|(i, b)| CoffObject::parse(format!("o{i}"), b).unwrap()).collect();
    let mut selection = Selection::default().last_wins(policy == Policy::Last);
    let skip = usize::from(strong.is_some());
    for (position, (_, row)) in rows.iter().enumerate() {
        let oi = position + skip;
        selection.insert::<false>(
            &objects,
            Alias {
                name: b"weak",
                fallback: objects[oi].symbol_name(&objects[oi].symbols[0]),
                object: oi,
                target: SymbolId::from_usize_unchecked(row.target as usize),
                search: 3,
            },
            prefer,
        );
    }
    let fallback = selection.names.get(b"weak".as_slice())?;
    rows.iter().find_map(|(_, row)| (*fallback == spelling(row.owner)).then_some(row.owner))
}

#[test]
fn paged_election_matches_the_full_chooser_across_edits_and_reopenings() {
    let dir = tempfile::tempdir().unwrap();
    for prefer in [false, true] {
        let s = session(dir.path());
        let mut rows: Vec<_> = (0..3000u32).map(|i| (order(u64::from(i), 1), candidate(i, 0, i % 5 == 0))).collect();
        let root = record(&s, &rows, prefer).unwrap();
        s.save();
        let s = session(dir.path());
        let mut group = Group::open(&s, root).unwrap();
        let mut seed = 0x9412_8374u64;
        for step in 0..180 {
            seed = seed.wrapping_mul(6364136223846793005).wrapping_add(1);
            let owner = (seed >> 32) as u32 % 27;
            let key = order(u64::from(owner), 1);
            let next =
                (step % 7 != 0).then(|| candidate(owner, if step % 3 == 0 { step + 1 } else { 0 }, seed & 4 == 0));
            rows.retain(|row| row.0 != key);
            if let Some(row) = next {
                rows.push((key, row));
            }
            group.set(key, next).unwrap();
            for strong in [None, Some(0), Some(owner)] {
                let expected = full_choice(&rows, prefer, strong);
                let actual = group
                    .selected(|name| Some(strong.map(u128::from) == Some(name)))
                    .unwrap()
                    .map(|(_, row)| row.owner);
                assert_eq!(actual, expected, "step={step} prefer={prefer} strong={strong:?}");
            }
        }
        let root = group.root();
        drop(group);
        s.save();
        let s = session(dir.path());
        let group = Group::open(&s, root).unwrap();
        assert_eq!(
            group.selected(|_| Some(false)).unwrap().map(|(_, row)| row.owner),
            full_choice(&rows, prefer, None)
        );
    }
}

#[test]
fn private_zero_needs_no_public_strength_proof_and_public_zero_does() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let rows = [(0, candidate(0, 0, false)), (u128::MAX, candidate(1, 7, false))];
    let root = record(&s, &rows, true).unwrap();
    s.save();
    let s = session(dir.path());
    let mut group = Group::open(&s, root).unwrap();
    assert_eq!(group.selected(|_| panic!("private fallback")), Some(Some(rows[1])));
    group.set(0, Some(candidate(0, 0, true))).unwrap();
    assert!(group.selected(|_| None).is_none());
    assert_eq!(group.selected(|_| Some(true)), Some(Some((0, candidate(0, 0, true)))));
    group.set(0, None).unwrap();
    assert_eq!(group.selected(|_| panic!("nonzero fallback")), Some(Some(rows[1])));
    group.set(u128::MAX, None).unwrap();
    assert_eq!(group.selected(|_| None), Some(None));
}

#[test]
fn source_codec_rejects_noncanonical_and_truncated_coordinates() {
    for source in [
        Source::Absolute(0),
        Source::Absolute(u32::MAX),
        Source::Section { section: u128::MAX, offset: 99 },
        Source::Undefined,
    ] {
        let row = Candidate { source, ..candidate(17, 0, true) };
        let bytes = row.encode();
        assert_eq!(Candidate::decode(&bytes), Some(row));
        for end in 0..bytes.len() {
            assert!(Candidate::decode(&bytes[..end]).is_none());
        }
        let mut extra = bytes.clone();
        extra.push(0);
        assert!(Candidate::decode(&extra).is_none());
        let mut flag = bytes.clone();
        flag[36] = 2;
        assert!(Candidate::decode(&flag).is_none());
        let mut kind = bytes;
        kind[37] = 3;
        assert!(Candidate::decode(&kind).is_none());
    }
    let mut bytes = candidate(0, 0, false).encode();
    bytes[42] = 1;
    assert!(Candidate::decode(&bytes).is_none());
}

#[test]
fn last_policy_tracks_source_identity_through_edits_retirement_and_reopening() {
    let dir = tempfile::tempdir().unwrap();
    let mut rows =
        vec![(0, candidate(0, 7, false)), (order(1, 1), candidate(1, 7, true)), (u128::MAX, candidate(2, 0, false))];
    let s = session(dir.path());
    let mut root = record_with_policy(&s, &rows, Policy::Last).unwrap();
    s.save();
    for (at, next) in [
        (0, Some(candidate(0, 99, false))),
        (u128::MAX, Some(candidate(2, 7, false))),
        (u128::MAX, None),
        (u128::MAX - 1, Some(candidate(3, 7, true))),
        (order(1, 1), None),
        (u128::MAX - 1, None),
        (0, None),
    ] {
        let s = session(dir.path());
        let mut group = Group::open(&s, root).unwrap();
        assert_eq!(group.get(at), Some(rows.iter().find(|row| row.0 == at).map(|row| row.1)));
        group.set(at, next).unwrap();
        rows.retain(|row| row.0 != at);
        if let Some(next) = next {
            rows.push((at, next));
        }
        let expected = full_choice_policy(&rows, Policy::Last, None);
        let chosen = group.selected(|_| panic!("last policy does not ask optional-zero strength")).unwrap();
        assert_eq!(chosen.map(|row| row.1.owner), expected);
        assert_eq!(initial_choice_with_policy(&rows, Policy::Last, |_| None), Some(chosen));
        root = group.root();
        drop(group);
        s.save();
    }
}

#[test]
fn unknown_persisted_election_policy_is_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let s = session(dir.path());
    let root = record_with_policy(&s, &[(0, candidate(0, 1, false))], Policy::Last).unwrap();
    s.save();
    let s = session(dir.path());
    let tree = bald_relink_state_map::Tree::new(&s, root).unwrap();
    let rows =
        vec![(0, tree.get(0).unwrap().unwrap().to_vec()), (1, tree.get(1).unwrap().unwrap().to_vec()), (2, vec![3])];
    let invalid = bald_relink_state_map::initial(&s, rows).unwrap();
    s.save();
    let s = session(dir.path());
    assert!(Group::open(&s, invalid).is_none());
}
