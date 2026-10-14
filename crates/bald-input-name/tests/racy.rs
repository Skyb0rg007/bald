//! A stat's change time is racy while a rewrite could still land in its tick.

use bald_input_name::racy_at;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

fn at(seconds: u64, nanos: u32) -> SystemTime {
    UNIX_EPOCH + Duration::new(seconds, nanos)
}

#[test]
fn fine_timestamps_are_racy_for_a_kernel_tick() {
    let changed = at(1_700_000_001, 123_456_789);
    assert!(racy_at(changed, changed + Duration::from_millis(10)));
    assert!(!racy_at(changed, changed + Duration::from_millis(100)));
    // A clock behind the file's time proves nothing.
    assert!(racy_at(changed, changed - Duration::from_secs(1)));
}

#[test]
fn coarse_timestamps_are_racy_for_their_whole_tick() {
    // Whole seconds (HFS+, ext4 with 128-byte inodes): a same-size rewrite
    // half a second later reads the same time.
    let second = at(1_700_000_001, 0);
    assert!(racy_at(second, second + Duration::from_millis(500)));
    assert!(racy_at(second, second + Duration::from_millis(1010)));
    assert!(!racy_at(second, second + Duration::from_millis(1100)));
    // FAT's two seconds.
    let fat = at(1_700_000_002, 0);
    assert!(racy_at(fat, fat + Duration::from_millis(1900)));
    assert!(!racy_at(fat, fat + Duration::from_millis(2100)));
    // exFAT's ten milliseconds.
    let exfat = at(1_700_000_001, 120_000_000);
    assert!(racy_at(exfat, exfat + Duration::from_millis(30)));
    assert!(!racy_at(exfat, exfat + Duration::from_millis(60)));
}
