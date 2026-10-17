//! `shrink_last` and `grow_last` on the latest allocation.

use bald_arena_core::{AlignArena, StorageOwner};

#[test]
fn shrinking_scrubs_the_padding_a_later_growth_hands_out() {
    let storage = StorageOwner::new();
    let arena = AlignArena::new();
    let buf = arena.alloc(&storage, 16);
    buf.fill(0xff);
    // Bytes 9..16 were written but stay inside the kept 16-byte block.
    // SAFETY: buf is the complete latest allocation; its full 16 bytes were written.
    let buf = unsafe { arena.shrink_last(buf, 9, 16) };
    // SAFETY: shrinking retained the complete latest allocation with no tail borrows.
    let buf = unsafe { arena.grow_last(buf, 64) }.expect("room in the block");
    assert!(buf[..9].iter().all(|&b| b == 0xff));
    assert!(buf[9..].iter().all(|&b| b == 0), "{buf:?}");
}
