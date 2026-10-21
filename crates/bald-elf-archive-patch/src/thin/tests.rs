use super::{Identity, path_identities};
use bald_input_name::NoteTime;

fn identity(path: &str, size: u64) -> Identity<'_> {
    Identity {
        path,
        size,
        time: NoteTime {
            mtime_ns: 19,
            stamp: 23,
        },
    }
}

#[test]
fn source_paths_remain_exact_and_independent_of_display_punctuation() {
    let paths = path_identities(
        [
            identity("dir(a)/member(b).o", 7),
            identity("dir(a)/member.o", 13),
        ]
        .into_iter(),
    );
    assert_eq!(paths["dir(a)/member(b).o"].unwrap().size, 7);
    assert_eq!(paths["dir(a)/member.o"].unwrap().size, 13);
    assert!(!paths.contains_key("member(b).o"));
}

#[test]
fn independent_reads_of_one_path_stay_ambiguous_even_with_equal_metadata() {
    for size in [7, 11] {
        let first = identity("entry.o", 7);
        let mut other = identity("entry.o", size);
        for stamp in [23, 29] {
            other.time.stamp = stamp;
            let paths = path_identities([first, other, first].into_iter());
            assert!(paths["entry.o"].is_none());
        }
    }
}
