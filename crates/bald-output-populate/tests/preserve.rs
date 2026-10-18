#![cfg(target_os = "linux")]

use bald_output_populate::Control;
use std::sync::Arc;

#[test]
fn preparing_existing_pages_preserves_every_byte_and_length() {
    use std::io::Write as _;
    let mut file = tempfile::tempfile().unwrap();
    let bytes: Vec<_> = (0..(2 * 1024 * 1024 + 17))
        .map(|n| (n % 251) as u8)
        .collect();
    file.write_all(&bytes).unwrap();
    let map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
    let control = Arc::new(Control::new(usize::MAX));
    let (file, map) = bald_output_populate::start(file, map, control, 4, true)
        .join()
        .unwrap();
    assert_eq!(file.metadata().unwrap().len(), bytes.len() as u64);
    assert_eq!(&*map, bytes.as_slice());
}

/// Pages of `[address, address + len)` mapped into this process (what RSS
/// counts), from `/proc/self/pagemap`'s present bit. Page-cache residency
/// would also count readahead neighbours that no worker touched.
fn resident_pages(address: usize, len: usize) -> usize {
    use std::io::{Read as _, Seek as _};
    let page = 4096;
    let mut pagemap = std::fs::File::open("/proc/self/pagemap").unwrap();
    pagemap
        .seek(std::io::SeekFrom::Start((address / page * 8) as u64))
        .unwrap();
    let mut entries = vec![0u8; len / page * 8];
    pagemap.read_exact(&mut entries).unwrap();
    entries
        .as_chunks::<8>()
        .0
        .iter()
        .filter(|e| u64::from_le_bytes(**e) >> 63 == 1)
        .count()
}

fn wait_for(mut done: impl FnMut() -> bool) {
    let start = std::time::Instant::now();
    while !done() {
        assert!(
            start.elapsed().as_secs() < 10,
            "preparation never got there"
        );
        std::thread::sleep(std::time::Duration::from_millis(2));
    }
}

#[test]
fn fresh_preparation_waits_at_its_limit_until_settled() {
    const MIB: usize = 1 << 20;
    let file = tempfile::tempfile().unwrap();
    file.set_len(8 * MIB as u64).unwrap();
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
    let address = map.as_mut_ptr() as usize;
    let control = Arc::new(Control::new(2 * MIB));
    let handle = bald_output_populate::start(file, map, control.clone(), 2, false);
    wait_for(|| resident_pages(address, 2 * MIB) == 2 * MIB / 4096);
    std::thread::sleep(std::time::Duration::from_millis(50));
    assert_eq!(
        resident_pages(address + 2 * MIB, 6 * MIB),
        0,
        "prepared past the limit"
    );
    control.settle_at(8 * MIB);
    wait_for(|| resident_pages(address, 8 * MIB) == 8 * MIB / 4096);
    control.stop();
    let (_file, map) = handle.join().unwrap();
    assert!(map.iter().all(|&b| b == 0));
}

#[test]
fn fresh_preparation_pauses_at_a_fast_hold_until_settled() {
    const MIB: usize = 1 << 20;
    for (rate, pauses) in [(0, true), (usize::MAX, false)] {
        let file = tempfile::tempfile().unwrap();
        file.set_len(8 * MIB as u64).unwrap();
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let address = map.as_mut_ptr() as usize;
        let control = Arc::new(Control::new(8 * MIB));
        control.hold_while_fast(2 * MIB, rate);
        let handle = bald_output_populate::start(file, map, control.clone(), 2, false);
        wait_for(|| resident_pages(address, 2 * MIB) == 2 * MIB / 4096);
        if pauses {
            std::thread::sleep(std::time::Duration::from_millis(50));
            let past = resident_pages(address + 2 * MIB, 6 * MIB);
            assert_eq!(past, 0, "prepared past the hold");
            control.settle_at(8 * MIB);
        }
        wait_for(|| resident_pages(address, 8 * MIB) == 8 * MIB / 4096);
        control.stop();
        let (_file, map) = handle.join().unwrap();
        assert!(map.iter().all(|&b| b == 0));
    }
}

#[cfg(target_os = "linux")]
#[test]
fn a_failed_reservation_prepares_nothing() {
    const MIB: usize = 1 << 20;
    let file = tempfile::tempfile().unwrap();
    file.set_len(8 * MIB as u64).unwrap();
    let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
    let address = map.as_mut_ptr() as usize;
    let control = Arc::new(Control::new(8 * MIB));
    // No filesystem reserves this much, so the fallocate fails.
    control.reserve_first(1 << 62);
    let handle = bald_output_populate::start(file, map, control.clone(), 2, false);
    let (_file, _map) = handle.join().unwrap();
    assert!(control.failed());
    assert_eq!(
        resident_pages(address, 8 * MIB),
        0,
        "prepared without a reservation"
    );
}

#[test]
fn deferred_preparation_waits_for_resume_and_preserves_existing_pages() {
    use std::io::Write as _;
    const MIB: usize = 1 << 20;
    for reused in [false, true] {
        let mut file = tempfile::tempfile().unwrap();
        let expected: Vec<_> = (0..8 * MIB)
            .map(|n| if reused { (n % 251) as u8 } else { 0 })
            .collect();
        if reused {
            file.write_all(&expected).unwrap();
        } else {
            file.set_len(expected.len() as u64).unwrap();
        }
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let address = map.as_mut_ptr() as usize;
        let control = Arc::new(Control::new(expected.len()).with_deferred_start());
        let handle = bald_output_populate::start(file, map, control.clone(), 4, reused);
        std::thread::sleep(std::time::Duration::from_millis(20));
        assert_eq!(resident_pages(address, expected.len()), 0);
        control.resume();
        wait_for(|| resident_pages(address, expected.len()) == expected.len() / 4096);
        control.stop();
        let (file, map) = handle.join().unwrap();
        assert_eq!(file.metadata().unwrap().len(), expected.len() as u64);
        assert_eq!(&*map, expected);
    }
}

#[test]
fn stopping_fresh_or_reused_deferred_preparation_does_not_require_resume() {
    use std::io::Write as _;
    for reused in [false, true] {
        let mut file = tempfile::tempfile().unwrap();
        let expected = vec![if reused { 0xa5 } else { 0 }; 8192];
        file.write_all(&expected).unwrap();
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let address = map.as_mut_ptr() as usize;
        let control = Arc::new(Control::new(expected.len()).with_deferred_start());
        let handle = bald_output_populate::start(file, map, control.clone(), 4, reused);
        control.stop();
        let (file, map) = handle.join().unwrap();
        assert_eq!(resident_pages(address, expected.len()), 0);
        assert_eq!(file.metadata().unwrap().len(), expected.len() as u64);
        assert_eq!(&*map, expected);
    }
}

#[test]
fn reused_prefix_waits_for_release_or_cancellation_and_preserves_partial_tail() {
    use std::io::Write as _;
    const MIB: usize = 1 << 20;
    for release in [false, true] {
        let mut file = tempfile::tempfile().unwrap();
        let bytes: Vec<_> = (0..8 * MIB + 17).map(|n| (n % 251) as u8).collect();
        file.write_all(&bytes).unwrap();
        let mut map = unsafe { memmap2::MmapMut::map_mut(&file).unwrap() };
        let address = map.as_mut_ptr() as usize;
        let control = Arc::new(Control::new(2 * MIB));
        let handle = bald_output_populate::start(file, map, control.clone(), 4, true);
        wait_for(|| resident_pages(address, 2 * MIB) == 2 * MIB / 4096);
        std::thread::sleep(std::time::Duration::from_millis(50));
        let mapped = bytes.len().next_multiple_of(4096);
        assert_eq!(resident_pages(address + 2 * MIB, mapped - 2 * MIB), 0);
        if release {
            control.settle_at(bytes.len());
            wait_for(|| resident_pages(address, mapped) == mapped / 4096);
        }
        control.stop();
        let (file, map) = handle.join().unwrap();
        if !release {
            assert_eq!(resident_pages(address + 2 * MIB, mapped - 2 * MIB), 0);
        }
        assert_eq!(file.metadata().unwrap().len(), bytes.len() as u64);
        assert_eq!(&*map, bytes.as_slice());
    }
}
