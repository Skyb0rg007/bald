use bald_fuzz::native_ctf::exercise;

#[test]
fn independent_gnu_seeds_reach_both_successful_merge_round_trips() {
    // These raw section fixtures carry their own strings and indexed symbols;
    // the fuzz entry point uses exactly the same empty external ReadContext.
    for seed in [
        include_bytes!("../../crates/bald-ctf-read/tests/fixtures/gcc-simple.ctf").as_slice(),
        include_bytes!("../../crates/bald-ctf-read/tests/fixtures/gnu-conflicts.ctf").as_slice(),
    ] {
        assert_eq!(exercise(seed), 2);
    }
}

#[test]
fn malformed_seeds_and_every_gnu_fixture_truncation_are_safe() {
    for malformed in [b"".as_slice(), &[0], &[0xff; 64], b"\xf2\xdf\x04\0"] {
        assert_eq!(exercise(malformed), 0);
    }
    for seed in [
        include_bytes!("../../crates/bald-ctf-read/tests/fixtures/gcc-simple.ctf").as_slice(),
        include_bytes!("../../crates/bald-ctf-read/tests/fixtures/gnu-conflicts.ctf").as_slice(),
    ] {
        for end in 0..seed.len() {
            exercise(&seed[..end]);
        }
    }
}
