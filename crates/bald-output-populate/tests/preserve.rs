#![cfg(target_os = "linux")]

#[test]
fn preparing_existing_pages_preserves_every_byte_and_length() {
    use std::io::Write as _;
    let mut file = tempfile::tempfile().unwrap();
    let bytes: Vec<_> = (0..(2 * 1024 * 1024 + 17))
        .map(|n| (n % 251) as u8)
        .collect();
    file.write_all(&bytes).unwrap();
    let map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
    let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let (file, map) = bald_output_populate::start(file, map, stop, 4, 4096, true)
        .join()
        .unwrap();
    assert_eq!(file.metadata().unwrap().len(), bytes.len() as u64);
    assert_eq!(&*map, bytes.as_slice());
}
