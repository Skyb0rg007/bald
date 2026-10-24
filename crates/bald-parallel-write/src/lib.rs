//! Low-level building blocks for disjoint parallel writes.
//!
//! These types centralize two contracts used throughout the linker:
//!
//! - workers may share a mutable allocation when every write is in bounds and
//!   no two live writes overlap; and
//! - uninitialized storage may become `T` only after every exposed slot has
//!   been written exactly once.
//!
//! The operations remain unsafe because those facts come from linker-specific
//! prefix sums, shards, or output placements. Keeping the pointer-to-reference,
//! `Sync`, allocation, and type-conversion machinery here means call sites only
//! need to document those domain facts.

use std::marker::PhantomData;
use std::mem::{ManuallyDrop, MaybeUninit};
use std::ops::Range;

union SeededOnceSlot<S: Copy, T: Copy> {
    seed: S,
    value: T,
}

/// A once-initialized value that reuses its cold seed's storage.
///
/// This is the compact counterpart of storing a seed beside `OnceLock<T>`:
/// initialization consumes the seed logically and overwrites those same
/// bytes with the immutable result. It is useful in hot descriptors where an
/// extra pointer solely for cold initialization would enlarge every record.
/// `Once` is the capability that serializes the only mutation and publishes
/// the resulting value to readers.
pub struct SeededOnce<S: Copy, T: Copy> {
    once: std::sync::Once,
    slot: std::cell::UnsafeCell<SeededOnceSlot<S, T>>,
}

impl<S: Copy, T: Copy> SeededOnce<S, T> {
    #[inline]
    pub const fn new(seed: S) -> Self {
        Self {
            once: std::sync::Once::new(),
            slot: std::cell::UnsafeCell::new(SeededOnceSlot { seed }),
        }
    }

    #[inline]
    pub fn get(&self) -> Option<T> {
        self.once.is_completed().then(|| {
            // SAFETY: completion publishes the initialized `value` member.
            unsafe { (*self.slot.get()).value }
        })
    }

    #[inline]
    pub fn get_or_init(&self, build: impl FnOnce(S) -> T) -> T {
        self.once.call_once(|| {
            // SAFETY: before the initializer completes, `new`'s seed is the
            // active member. `Once` admits exactly one initializer.
            let seed = unsafe { (*self.slot.get()).seed };
            let value = build(seed);
            // SAFETY: this is the unique write and `Once` publishes it.
            unsafe { (*self.slot.get()).value = value };
        });
        // SAFETY: returning from `call_once` observes the initialized member.
        unsafe { (*self.slot.get()).value }
    }
}

// SAFETY: `Once` serializes the only union-member transition and publishes it
// before readers can observe completion. Both possible active members are
// themselves safe to share.
unsafe impl<S: Copy + Sync, T: Copy + Sync> Sync for SeededOnce<S, T> {}

/// A lifetime-tracked mutable slice shared by disjoint parallel writers.
pub struct SharedMut<'a, T> {
    ptr: *mut T,
    len: usize,
    borrow: PhantomData<&'a mut [T]>,
}

impl<'a, T> SharedMut<'a, T> {
    #[inline]
    pub fn new(slice: &'a mut [T]) -> Self {
        Self {
            ptr: slice.as_mut_ptr(),
            len: slice.len(),
            borrow: PhantomData,
        }
    }

    #[inline(always)]
    pub fn len(self) -> usize {
        self.len
    }

    #[inline(always)]
    pub fn is_empty(self) -> bool {
        self.len == 0
    }

    /// Return the allocation's base pointer without creating a reference.
    #[inline(always)]
    pub fn as_mut_ptr(self) -> *mut T {
        self.ptr
    }

    /// Borrow the complete allocation for one writer.
    ///
    /// # Safety
    ///
    /// For the returned borrow's duration, no other access through this or a
    /// copied `SharedMut` may overlap it.
    #[inline(always)]
    pub unsafe fn as_mut_slice(self) -> &'a mut [T] {
        // SAFETY: construction retains the original mutable borrow; the caller
        // supplies the non-overlap guarantee required to materialize another.
        unsafe { std::slice::from_raw_parts_mut(self.ptr, self.len) }
    }

    /// Borrow one in-bounds range owned by the current writer.
    ///
    /// # Safety
    ///
    /// `range` must be in bounds and must not overlap any concurrent access.
    #[inline(always)]
    pub unsafe fn range(self, range: Range<usize>) -> &'a mut [T] {
        debug_assert!(range.start <= range.end && range.end <= self.len);
        // SAFETY: bounds and disjointness are the caller's contract.
        unsafe {
            std::slice::from_raw_parts_mut(self.ptr.add(range.start), range.end - range.start)
        }
    }

    /// Write one in-bounds slot owned by the current writer.
    ///
    /// # Safety
    ///
    /// `index` must be in bounds and its slot must not overlap any concurrent
    /// access. If the old value is initialized, the caller is also responsible
    /// for whether overwriting it without dropping is valid.
    #[inline(always)]
    pub unsafe fn write(&self, index: usize, value: T) {
        debug_assert!(index < self.len);
        // SAFETY: bounds and disjointness are the caller's contract.
        unsafe { self.ptr.add(index).write(value) };
    }

    /// Copy values into an in-bounds range owned by the current writer.
    ///
    /// # Safety
    ///
    /// The destination must be in bounds, disjoint from `source`, and must not
    /// overlap any concurrent access. The caller owns any drop implications of
    /// replacing destination values or subsequently forgetting source values.
    #[inline(always)]
    pub unsafe fn copy_from_nonoverlapping(&self, start: usize, source: *const T, len: usize) {
        debug_assert!(start <= self.len && len <= self.len - start);
        // SAFETY: bounds, source validity, and disjointness are the caller's
        // contract.
        unsafe { std::ptr::copy_nonoverlapping(source, self.ptr.add(start), len) };
    }
}

impl<T> Copy for SharedMut<'_, T> {}

impl<T> Clone for SharedMut<'_, T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

// SAFETY: moving or sharing the capability does not access `T`. All access is
// behind methods whose contracts require in-bounds, disjoint writes, and `T`
// itself may be transferred between threads.
unsafe impl<T: Send> Send for SharedMut<'_, T> {}
unsafe impl<T: Send> Sync for SharedMut<'_, T> {}

/// A vector whose slots are allocated but deliberately uninitialized.
pub struct UninitVec<T> {
    slots: Vec<MaybeUninit<T>>,
}

impl<T> UninitVec<T> {
    #[inline]
    pub fn new(len: usize) -> Self {
        Self::with_spare(len, 0)
    }

    /// Allocate `len` uninitialized slots, leaving capacity for later pushes.
    /// The spare tail never becomes part of the initialization contract.
    #[inline]
    pub fn with_spare(len: usize, spare: usize) -> Self {
        let capacity = len
            .checked_add(spare)
            .expect("uninitialized vector capacity overflow");
        let mut slots = Vec::with_capacity(capacity);
        // SAFETY: every bit pattern is valid for `MaybeUninit<T>`.
        unsafe { slots.set_len(len) };
        Self { slots }
    }

    #[inline]
    pub fn writer(&mut self) -> SharedInit<'_, T> {
        SharedInit {
            slots: SharedMut::new(&mut self.slots),
        }
    }

    /// Convert the allocation after every slot has been initialized.
    ///
    /// # Safety
    ///
    /// Every slot must contain a valid `T`, and all writers must have finished.
    #[inline]
    pub unsafe fn assume_init(self) -> Vec<T> {
        let slots = ManuallyDrop::new(self.slots);
        // SAFETY: `MaybeUninit<T>` has the same layout as `T`; the caller
        // guarantees initialization and the writer borrow has ended.
        unsafe {
            Vec::from_raw_parts(
                slots.as_ptr().cast_mut().cast::<T>(),
                slots.len(),
                slots.capacity(),
            )
        }
    }
}

/// Shared write access to the slots of an [`UninitVec`].
pub struct SharedInit<'a, T> {
    slots: SharedMut<'a, MaybeUninit<T>>,
}

impl<T> Copy for SharedInit<'_, T> {}

impl<T> Clone for SharedInit<'_, T> {
    #[inline(always)]
    fn clone(&self) -> Self {
        *self
    }
}

impl<T> SharedInit<'_, T> {
    #[inline]
    pub fn new(slots: &mut [MaybeUninit<T>]) -> SharedInit<'_, T> {
        SharedInit {
            slots: SharedMut::new(slots),
        }
    }

    #[inline(always)]
    pub fn len(&self) -> usize {
        self.slots.len()
    }

    #[inline(always)]
    pub fn is_empty(&self) -> bool {
        self.slots.is_empty()
    }

    /// Initialize one slot owned by the current writer.
    ///
    /// # Safety
    ///
    /// `index` must be in bounds, no other writer may access that slot, and the
    /// slot must not already contain a value requiring drop.
    #[inline(always)]
    pub unsafe fn write(&self, index: usize, value: T) {
        // SAFETY: forwarded from the caller; wrapping makes arbitrary old bytes
        // a valid `MaybeUninit<T>` value.
        unsafe { self.slots.write(index, MaybeUninit::new(value)) };
    }

    /// Move a non-overlapping source slice into this allocation.
    ///
    /// # Safety
    ///
    /// The destination range must be in bounds and exclusively owned by this
    /// writer. The caller must prevent the moved source values from dropping.
    #[inline(always)]
    pub unsafe fn copy_from_nonoverlapping(&self, start: usize, source: *const T, len: usize) {
        debug_assert!(start <= self.len() && len <= self.len() - start);
        // SAFETY: `MaybeUninit<T>` has `T`'s layout, and all remaining
        // requirements are forwarded from the caller.
        unsafe {
            self.slots
                .copy_from_nonoverlapping(start, source.cast::<MaybeUninit<T>>(), len)
        };
    }
}

/// Expose an initialized prefix of a `MaybeUninit` slice.
///
/// # Safety
///
/// `len` must not exceed `slots.len()`, and every slot below `len` must contain
/// a valid `T`. No mutable access to those slots may overlap the returned slice.
#[inline(always)]
pub unsafe fn assume_init_prefix<T>(slots: &[MaybeUninit<T>], len: usize) -> &[T] {
    debug_assert!(len <= slots.len());
    // SAFETY: `MaybeUninit<T>` has `T`'s layout and initialization is the
    // caller's contract.
    unsafe { std::slice::from_raw_parts(slots.as_ptr().cast::<T>(), len) }
}

/// Expose an initialized mutable prefix of a `MaybeUninit` slice.
///
/// # Safety
///
/// `len` must not exceed `slots.len()`, every slot below it must contain a
/// valid `T`, and no other access may overlap the returned slice.
#[inline(always)]
pub unsafe fn assume_init_prefix_mut<T>(slots: &mut [MaybeUninit<T>], len: usize) -> &mut [T] {
    debug_assert!(len <= slots.len());
    // SAFETY: `MaybeUninit<T>` has `T`'s layout and initialization is the
    // caller's contract.
    unsafe { std::slice::from_raw_parts_mut(slots.as_mut_ptr().cast::<T>(), len) }
}

/// Expose a completely initialized mutable `MaybeUninit` slice as `T`.
///
/// # Safety
///
/// Every slot must contain a valid `T`, and no other access may overlap the
/// returned slice.
#[inline(always)]
pub unsafe fn assume_init_mut<T>(slots: &mut [MaybeUninit<T>]) -> &mut [T] {
    // SAFETY: `MaybeUninit<T>` has `T`'s layout and initialization is the
    // caller's contract.
    unsafe { std::slice::from_raw_parts_mut(slots.as_mut_ptr().cast::<T>(), slots.len()) }
}

/// Concatenate `parts` in order, moving each part on its own worker. A
/// serial flatten of large per-file or per-shard results copies every
/// element on one thread and repeatedly grows the destination.
pub fn par_flatten<T: Send>(parts: Vec<Vec<T>>) -> Vec<T> {
    use rayon::prelude::*;
    let total = parts.iter().map(Vec::len).sum();
    // ZST lengths can overflow the sum without allocating; retain the old
    // rejection path for nonempty parts whose wrapped total is zero.
    if total == 0 && parts.iter().all(Vec::is_empty) {
        return Vec::new();
    }
    let mut out: Vec<T> = Vec::with_capacity(total);
    let mut rest = &mut out.spare_capacity_mut()[..total];
    let mut slots = Vec::with_capacity(parts.len());
    for part in &parts {
        let (head, tail) = rest.split_at_mut(part.len());
        slots.push(head);
        rest = tail;
    }
    slots.into_par_iter().zip(parts).for_each(|(slot, part)| {
        for (slot, value) in slot.iter_mut().zip(part) {
            slot.write(value);
        }
    });
    // SAFETY: the disjoint slots cover exactly `total` elements, and each
    // slot received one value from the part of the same length.
    unsafe { out.set_len(total) };
    out
}

/// Merge per-shard items into ordinal order without sorting: a bit per
/// possible ordinal (below `total`) marks each item's, and word popcount
/// prefixes give every item its rank.
///
/// # Safety
///
/// Every item's ordinal must be below `total` and unique across `parts`:
/// two items with one ordinal would write the same output slot concurrently.
pub unsafe fn in_ordinal_order<T: Send + Sync, U: Send>(
    parts: Vec<Vec<T>>,
    total: usize,
    ordinal: impl Fn(&T) -> usize + Sync,
    convert: impl Fn(T) -> U + Sync,
) -> Vec<U> {
    use rayon::prelude::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    let words: Vec<AtomicU64> = (0..total.div_ceil(64))
        .into_par_iter()
        .map(|_| AtomicU64::new(0))
        .collect();
    parts.par_iter().for_each(|part| {
        for item in part {
            let ordinal = ordinal(item);
            words[ordinal / 64].fetch_or(1 << (ordinal % 64), Ordering::Relaxed);
        }
    });
    let words: Vec<u64> = words.into_par_iter().map(AtomicU64::into_inner).collect();
    const BLOCK: usize = 4096;
    let block_counts: Vec<usize> = words
        .par_chunks(BLOCK)
        .map(|block| block.iter().map(|word| word.count_ones() as usize).sum())
        .collect();
    let mut starts = Vec::with_capacity(words.len());
    let mut rank = 0usize;
    for (block, &count) in words.chunks(BLOCK).zip(&block_counts) {
        let mut at = rank;
        for word in block {
            starts.push(at);
            at += word.count_ones() as usize;
        }
        rank += count;
    }
    let count = rank;
    let mut out: Vec<U> = Vec::with_capacity(count);
    let slots = SharedInit::new(&mut out.spare_capacity_mut()[..count]);
    parts.into_par_iter().for_each(|part| {
        for item in part {
            let ordinal = ordinal(&item);
            let below = words[ordinal / 64] & ((1u64 << (ordinal % 64)) - 1);
            let rank = starts[ordinal / 64] + below.count_ones() as usize;
            // SAFETY: the caller guarantees unique ordinals, so every rank
            // is a distinct slot below `count`, written exactly once.
            unsafe { slots.write(rank, convert(item)) };
        }
    });
    // SAFETY: every one of the `count` marked ordinals wrote its slot.
    unsafe { out.set_len(count) };
    out
}

static PREFETCH_AHEAD: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Turns lookahead prefetching on or off for the rest of the link. A walk
/// that runs ahead of itself only to issue `prefetch_read` pays for the
/// extra loads and branches on every link but saves misses only when its
/// data is out of cache, so the ELF driver turns it on for large links once
/// expansion has measured the inputs. Off by default; it never changes
/// output.
pub fn set_prefetch_ahead(enabled: bool) {
    PREFETCH_AHEAD.store(enabled, std::sync::atomic::Ordering::Relaxed);
}

/// Whether lookahead prefetching is on (see `set_prefetch_ahead`). Read it
/// once before a walk, not per element.
#[inline]
pub fn prefetch_ahead() -> bool {
    PREFETCH_AHEAD.load(std::sync::atomic::Ordering::Relaxed)
}

/// A hint to fetch the cache line holding `value`: for walks whose next
/// reads are scattered but known a few steps ahead.
#[inline(always)]
pub fn prefetch_read<T: ?Sized>(value: &T) {
    #[cfg(target_arch = "x86_64")]
    // SAFETY: a prefetch hint for a live reference; it never faults.
    unsafe {
        use core::arch::x86_64::{_MM_HINT_T0, _mm_prefetch};
        _mm_prefetch((value as *const T).cast::<i8>(), _MM_HINT_T0);
    }
    #[cfg(all(target_os = "linux", target_arch = "aarch64"))]
    // SAFETY: PRFM is a non-faulting cache hint for a live reference. It
    // neither loads a value nor changes the referenced memory.
    unsafe {
        core::arch::asm!(
            "prfm pldl1keep, [{address}]",
            address = in(reg) (value as *const T).cast::<u8>(),
            options(nostack, preserves_flags, readonly),
        );
    }
    #[cfg(not(any(
        target_arch = "x86_64",
        all(target_os = "linux", target_arch = "aarch64")
    )))]
    let _ = value;
}

/// Append runs in order, copying them into their reserved ranges in
/// parallel (on `pool` when given): a segment of the extraction drain can
/// queue hundreds of thousands of references.
pub fn append_runs<'r, T: Copy + Send + Sync + 'r>(
    pool: Option<&rayon::ThreadPool>,
    out: &mut Vec<T>,
    runs: impl Iterator<Item = &'r [T]>,
) {
    let runs: Vec<&[T]> = runs.filter(|run| !run.is_empty()).collect();
    let total: usize = runs.iter().map(|run| run.len()).sum();
    if total < 1 << 14 {
        for run in runs {
            out.extend_from_slice(run);
        }
        return;
    }
    let start = out.len();
    out.reserve(total);
    let spare = &mut out.spare_capacity_mut()[..total];
    let mut pieces = Vec::with_capacity(runs.len());
    let mut rest = spare;
    for run in &runs {
        let (piece, tail) = rest.split_at_mut(run.len());
        pieces.push((piece, *run));
        rest = tail;
    }
    let write = || {
        use rayon::prelude::*;
        pieces.into_par_iter().for_each(|(piece, run)| {
            for (slot, &value) in piece.iter_mut().zip(run) {
                slot.write(value);
            }
        });
    };
    match pool {
        Some(pool) => pool.install(write),
        None => write(),
    }
    // SAFETY: the pieces partition the first `total` spare slots, and every
    // slot of each piece was written from its equally long run.
    unsafe { out.set_len(start + total) };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn prefetch_preserves_live_empty_and_unsized_values() {
        prefetch_read(&());
        prefetch_read(&[] as &[u8]);
        prefetch_read("");
        let value = [123_u64, 456];
        prefetch_read(&value);
        prefetch_read(&value[..]);
        assert_eq!(value, [123, 456]);
    }

    #[test]
    fn par_flatten_preserves_order_and_moves_owned_values() {
        let parts: Vec<Vec<String>> = (0..50)
            .map(|part| (0..part % 7).map(|i| format!("{part}.{i}")).collect())
            .collect();
        let expected: Vec<String> = parts.iter().flatten().cloned().collect();
        assert_eq!(par_flatten(parts), expected);
    }

    #[test]
    fn seeded_once_builds_and_publishes_one_value() {
        let cell = SeededOnce::new(21u64);
        std::thread::scope(|scope| {
            for _ in 0..4 {
                scope.spawn(|| assert_eq!(cell.get_or_init(|seed| seed * 2), 42));
            }
        });
        assert_eq!(cell.get(), Some(42));
    }

    #[test]
    fn disjoint_ranges_share_one_slice() {
        let mut values = [0u32; 4];
        let shared = SharedMut::new(&mut values);
        std::thread::scope(|scope| {
            for (index, value) in [3, 5, 7, 9].into_iter().enumerate() {
                scope.spawn(move || {
                    // SAFETY: each scoped worker owns one distinct index.
                    unsafe { shared.write(index, value) };
                });
            }
        });
        assert_eq!(values, [3, 5, 7, 9]);
    }

    #[test]
    fn initializes_vector_without_default_values() {
        let mut values = UninitVec::new(3);
        let writer = values.writer();
        // SAFETY: each in-bounds slot is initialized exactly once.
        unsafe {
            writer.write(0, String::from("a"));
            writer.write(1, String::from("b"));
            writer.write(2, String::from("c"));
        }
        // SAFETY: all writers ended and all three slots were initialized.
        let values = unsafe { values.assume_init() };
        assert_eq!(values, ["a", "b", "c"]);
    }
}

#[cfg(test)]
mod spare_tests {
    use super::UninitVec;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    struct Item(Arc<AtomicUsize>, usize);
    impl Drop for Item {
        fn drop(&mut self) {
            self.0.fetch_add(1, Ordering::Relaxed);
        }
    }
    #[test]
    fn initialized_prefix_can_grow_without_copying_or_dropping_spare_slots() {
        let drops = Arc::new(AtomicUsize::new(0));
        let mut slots = UninitVec::with_spare(2, 3);
        let writer = slots.writer();
        assert_eq!(writer.len(), 2);
        // SAFETY: each of the two exposed slots is initialized once.
        unsafe {
            writer.write(0, Item(drops.clone(), 0));
            writer.write(1, Item(drops.clone(), 1));
        }
        // SAFETY: all exposed slots are initialized and writers have ended.
        let mut values = unsafe { slots.assume_init() };
        assert_eq!(values.len(), 2);
        assert!(values.capacity() >= 5);
        let pointer = values.as_ptr();
        for index in 2..5 {
            values.push(Item(drops.clone(), index));
        }
        assert_eq!(values.as_ptr(), pointer);
        assert_eq!(
            values.iter().map(|item| item.1).collect::<Vec<_>>(),
            [0, 1, 2, 3, 4]
        );
        drop(values);
        assert_eq!(drops.load(Ordering::Relaxed), 5);
    }
    #[test]
    #[should_panic(expected = "uninitialized vector capacity overflow")]
    fn spare_capacity_overflow_is_checked_before_allocation() {
        let _ = UninitVec::<()>::with_spare(usize::MAX, 1);
    }
}
