#![cfg(target_os = "linux")]
use bald_output_populate::spawn_tail_write;
use memmap2::MmapMut;
use std::io::Write;
use std::sync::Arc;
use std::sync::atomic::AtomicBool;
use std::time::{Duration, UNIX_EPOCH};

#[test]
fn tail_preparation_preserves_bytes_and_honors_cancellation_on_a_partial_page() {
    let mut file = tempfile::tempfile().unwrap();
    let expected: Vec<u8> = (0..(2 << 20) + 17)
        .map(|i| (i as u8).wrapping_mul(73).wrapping_add(3))
        .collect();
    file.write_all(&expected).unwrap();
    // SAFETY: file and mapping stay owned and are never resized before join.
    let map = unsafe { MmapMut::map_mut(&file).unwrap() };
    for cancel in [true, false] {
        let old = UNIX_EPOCH + Duration::from_secs(1_000_000_000);
        file.set_times(std::fs::FileTimes::new().set_modified(old))
            .unwrap();
        // SAFETY: writable map is retained until join; tail is in bounds.
        let thread = unsafe {
            spawn_tail_write(
                map.as_ptr() as usize,
                map.len(),
                4096 + 7,
                Arc::new(AtomicBool::new(cancel)),
            )
        };
        thread.join().unwrap();
        assert_eq!(&map[..], expected);
        if cancel {
            assert_eq!(file.metadata().unwrap().modified().unwrap(), old);
        }
    }
}
