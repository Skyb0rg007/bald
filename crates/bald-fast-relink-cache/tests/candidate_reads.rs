//! Stable candidate storage keeps the source's observed generation.
use bald_input_name::note_time;
use bald_input_patch_bytes::InputBytes;
#[test]
fn candidate_reads_prove_their_times() {
    let path = std::env::temp_dir().join(format!(
        "bald-candidate-read-{}-{:?}",
        std::process::id(),
        std::thread::current().id()
    ));
    let name = path.to_str().unwrap();
    for size in [4, (4 << 20) + 1] {
        let bytes = vec![b'A'; size];
        std::fs::write(&path, &bytes).unwrap();
        std::thread::sleep(std::time::Duration::from_millis(60));
        let read_time = note_time(&std::fs::metadata(&path).unwrap());
        for map in [false, true] {
            let (data, time) = InputBytes::read(name, None, 8 << 20, map).unwrap();
            assert_eq!(&*data, &bytes, "map={map}, size={size}");
            assert_eq!(time, Some(read_time), "map={map}, size={size}");
            // Darwin's small-read policy belongs to the caller
            // (bald-fast-relink-inspect); a requested map always maps.
            assert_eq!(matches!(data, InputBytes::Mapped(..)), map || size > bald_input_patch_bytes::MAP_ABOVE_BYTES);
            assert!(InputBytes::read(name, None, 3, map).is_none());
        }
    }
    let before = bald_input_cache_io::stat_id(&std::fs::metadata(&path).unwrap());
    let time = note_time(&std::fs::metadata(&path).unwrap());
    std::thread::sleep(std::time::Duration::from_millis(10));
    std::fs::write(&path, b"BBBBB").unwrap();
    assert_ne!(note_time(&std::fs::metadata(&path).unwrap()), time);
    for map in [false, true] {
        assert!(InputBytes::read(name, Some(before), 8 << 20, map).is_none());
    }
    std::fs::remove_file(path).unwrap();
}
