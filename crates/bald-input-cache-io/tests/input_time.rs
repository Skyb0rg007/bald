use bald_input_cache_io::time_now;
use bald_input_name::note_time;

/// An input rewritten in place, even to the same size, no longer
/// vouches for the bytes the link read.
#[test]
fn rewritten_input_moves_its_times() {
    let path = std::env::temp_dir().join(format!(
        "bald-cache-unmoved-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    std::fs::write(&path, b"AAAA").unwrap();
    let time = note_time(&std::fs::metadata(&path).unwrap());
    assert_eq!(time_now(&path, 4), Some(time));
    assert_eq!(time_now(&path, 5), None);
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(&path, b"BBBB").unwrap();
    assert!(time_now(&path, 4).is_some_and(|now| now != time));
    std::fs::remove_file(&path).unwrap();
    assert_eq!(time_now(&path, 4), None);
}
