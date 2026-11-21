//! Attempts that keep being refused are spaced out.
//!
//! A build whose every edit is refused (one that compiles a directory at a
//! time into objects no patch places sooner than a link, DuckDB's) paid
//! for the proof and the refusal on every link: 200 ms of each 480 ms
//! link, where a link without `--incremental` takes 270. After three
//! refusals in a row that each took long enough to matter, the next four
//! links are not tried; refused again, the next eight, and so on to 64. A
//! patch that is made starts the count again, unless it took longer than
//! the link in full last did: it is counted with the refusals, for the
//! link it kept waiting would have been sooner (a 12 MiB edit of DuckDB
//! took a patch 630 ms and takes a link 260). An attempt that took twice
//! what the link in full does, patched or refused, is spaced out at once.
//!
//! And an edit as large as one whose patch took longer than the link in
//! full is not tried: what a patch costs for its size is the project's (a
//! unity build's objects of thousands of sections, 40 ms a MiB where
//! another's take 8), and no fixed share of the image tells it. The
//! smallest such edit is remembered; every 32nd link it would stop is
//! tried all the same, and one that then wins forgets it.
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// A refusal sooner than this costs a link too little to count.
const COSTLY: Duration = Duration::from_millis(50);

/// What a refusal for what an edit's moved code or data reaches says.
const REACHES: &str = " reaches ";

/// The links not to try after `refused` refusals in a row: none before
/// the third.
fn pause(refused: u32) -> u32 {
    match refused {
        0..=2 => 0,
        refused => 4 << (refused - 3).min(4),
    }
}

/// `BALD_REPLACE_SPACING=eager`: every refusal counts, however soon it
/// came. Links of test programs take a few milliseconds, and none of their
/// refusals would space anything: so a fuzzer has links that are not
/// tried, that rest, and that keep what the next one patches.
fn eager() -> bool {
    std::env::var_os("BALD_REPLACE_SPACING").is_some_and(|value| value == "eager")
}

/// The refusals in a row from which the links not tried rest: 16 links or
/// more. The link that starts to rest, and the one that keeps a patch's
/// records again, cannot use what the link before it kept of its layout:
/// each took mold 70 to 100 ms more on eight cores, where a resting link
/// saves 20 to 50. Four or eight links are too few to win that back.
const RESTED: u32 = 5;

/// The refusals in a row a cache's links have met, and the links still to
/// pass before the next attempt.
pub struct Record {
    path: Option<PathBuf>,
    refused: u32,
    skip: u32,
    /// What the last link in full took, in milliseconds; 0 if none is known.
    full: u32,
    /// The KiB of the smallest edit whose patch lost to the link in full
    /// (0 if none has), and the links not tried for being as large.
    lost: u32,
    stopped: u32,
    /// The links still not to lay a thread-local template out again in:
    /// the last time one was to be, more objects read it than a patch
    /// lays out sooner than a link.
    template: u32,
    /// The objects whose last edit reached more than a patch lays out
    /// sooner than a link (each by a hash of its key), and the edits of
    /// each still not to try.
    outgrown: Vec<(u64, u32)>,
}

impl Record {
    /// The record beside `cache`; none where `BALD_REPLACE_SPACING=0`. What
    /// a link does must not follow from how long another took where links
    /// are compared with one another: a test suite turns this off.
    pub fn of(cache: Option<&Path>) -> Self {
        let spaced = std::env::var_os("BALD_REPLACE_SPACING").is_none_or(|value| value != "0");
        Self::at(cache.filter(|_| spaced))
    }

    fn at(cache: Option<&Path>) -> Self {
        let path = cache.map(|cache| bald_input_cache_io::side_file(cache, ".elf-refused"));
        // (A record of 12 bytes is one from before edits' sizes were kept.)
        let bytes = path
            .as_deref()
            .and_then(|path| std::fs::read(path).ok())
            .filter(|bytes| [12, 20].contains(&bytes.len()) || bytes.len() >= 24 && bytes.len() % 12 == 0);
        let word = |at: usize| {
            bytes.as_deref().and_then(|bytes| bytes.get(at..at + 4)?.try_into().ok()).map(u32::from_le_bytes)
        };
        let [refused, skip, full, lost, stopped, template] = [0, 4, 8, 12, 16, 20].map(|at| word(at).unwrap_or(0));
        let entry = |entry: &[u8; 12]| {
            let (object, left) = entry.split_at(8);
            Some((u64::from_le_bytes(object.try_into().ok()?), u32::from_le_bytes(left.try_into().ok()?)))
        };
        let outgrown = bytes.as_deref().and_then(|bytes| bytes.get(24..)).unwrap_or_default();
        let outgrown = outgrown.as_chunks::<12>().0.iter().filter_map(entry).collect();
        Self { path, refused, skip, full, lost, stopped, template, outgrown }
    }

    fn write(&self) {
        if let Some(path) = &self.path {
            let words = [self.refused, self.skip, self.full, self.lost, self.stopped, self.template];
            let mut bytes = words.map(u32::to_le_bytes).concat();
            for (object, left) in &self.outgrown {
                bytes.extend(object.to_le_bytes().into_iter().chain(left.to_le_bytes()));
            }
            let _ = std::fs::write(path, bytes);
        }
    }

    /// Whether this link is one not to try that is not the last of them:
    /// such a link is made as one no patch is asked of. What a link keeps
    /// for the patch after it costs a build with few cores a sixth of the
    /// link (DuckDB's, on eight: 300 ms for 255), in each of up to 64 links
    /// that no patch follows. The last of them keeps it, for the link that
    /// is tried next. The link is counted where it would have been tried
    /// ([`rested`]): one patched in place was never one to count.
    pub fn rests(&self) -> Option<u32> {
        let left =
            self.skip.checked_sub(1).filter(|&left| left != 0 && self.refused >= if eager() { 3 } else { RESTED })?;
        RESTING.store(true, std::sync::atomic::Ordering::Relaxed);
        Some(left)
    }

    /// Whether this link is one not to try: the refusals met, and the
    /// links left after it.
    pub fn skips(&mut self) -> Option<(u32, u32)> {
        self.skip = self.skip.checked_sub(1)?;
        self.write();
        Some((self.refused, self.skip))
    }

    /// A thread-local template that changed is to be laid out again, with
    /// every object that has such data or reads it. Where that is refused
    /// in the end, finding so took the patch most of what a link takes
    /// (DuckDB's: 265 ms before a link of 370, for a read of a shared
    /// library's variable in one of 23 objects), and the program's next
    /// such edit would find the same: the next 32 are told so at once,
    /// unless this one's patch is made.
    pub fn template_tried(mut self) {
        TEMPLATE.store(true, std::sync::atomic::Ordering::Relaxed);
        self.template = 32;
        self.write();
    }

    /// Whether this link's changed template is one not to lay out again,
    /// counting it.
    pub fn template_waits(mut self) -> bool {
        let Some(left) = self.template.checked_sub(1) else {
            return false;
        };
        self.template = left;
        self.write();
        true
    }

    /// A link whose options no re-placing patch takes found no patch in
    /// place either: it was made in full, with a slot for each function to
    /// grow in and all a patch needs kept, for nothing. Such links are
    /// spaced as refused attempts are, whatever they took: what they cost
    /// is the link's own time (mold's, 272 ms for 254, in each of 46 links
    /// of which none was patched). One that is among those not to try, the
    /// last of them, is counted off.
    pub fn unserved(mut self) {
        match self.skip.checked_sub(1) {
            Some(left) => self.skip = left,
            None => {
                self.refused = self.refused.saturating_add(1);
                self.skip = pause(self.refused);
            }
        }
        self.write();
    }

    /// Such a link was patched in place: the next are tried.
    pub fn served(mut self) {
        if (self.refused, self.skip) != (0, 0) {
            (self.refused, self.skip) = (0, 0);
            self.write();
        }
    }

    /// An attempt was refused after `took`, for `reason`. One refused late
    /// for what its edit reaches is of an object whose code is one section
    /// that moves whole (a build without `-ffunction-sections`): what
    /// refers into it is laid out with it, or the thread-local data it
    /// carries is. Finding that took an edit of DuckDB 150 to 230 ms before
    /// a link of 250, and the object's next edit finds the same, while
    /// eleven of fourteen other objects as large are patched in half the
    /// link's time: so it is the object that is remembered, for its next
    /// 32 edits.
    pub fn refused_for(mut self, took: Duration, reason: &str) {
        if reason.contains(REACHES) && took >= 2 * COSTLY {
            let edited = lock(&EDITED).clone();
            self.outgrown.retain(|(object, _)| !edited.contains(object));
            self.outgrown.extend(edited.into_iter().map(|object| (object, 32)));
            // (The oldest go first, past a few dozen.)
            let extra = self.outgrown.len().saturating_sub(32);
            self.outgrown.drain(..extra);
            // It says nothing of the next link's edit, of another object:
            // three such in a row had the patches of two others, each half
            // the link's time, not tried.
            if let Some(link) = link().as_mut() {
                link.1 = took;
            }
            return self.write();
        }
        self.refused(took)
    }

    /// Whether one of the objects this link's edit changes (`keys`, as the
    /// state names them) is one whose edits are not tried, counting it.
    pub fn outgrew<'a>(mut self, keys: impl Iterator<Item = &'a str>) -> bool {
        let hash = |key: &str| {
            key.bytes().fold(0xcbf2_9ce4_8422_2325, |hash: u64, byte| {
                (hash ^ u64::from(byte)).wrapping_mul(0x0000_0100_0000_01b3)
            })
        };
        let edited: Vec<u64> = keys.map(hash).collect();
        let waits = self.outgrown.iter_mut().find(|(object, left)| *left != 0 && edited.contains(object));
        let waited = waits.map(|(_, left)| *left -= 1).is_some();
        *lock(&EDITED) = edited;
        if waited {
            self.write();
        }
        waited
    }

    /// An attempt was refused after `took`.
    pub fn refused(mut self, took: Duration) {
        if let Some(link) = link().as_mut() {
            link.1 = took;
        }
        if took >= COSTLY || eager() {
            // One that took twice what the link in full does is as good as
            // three: the next links are not kept waiting to learn it again.
            let twice = self.full != 0 && took >= 4 * COSTLY && took.as_millis() > 2 * u128::from(self.full);
            self.refused = self.refused.saturating_add(1).max(if twice { 3 } else { 0 });
            // Twice as many each time, to 64: a build no patch serves then
            // pays for one attempt in 65 links, and one whose edits become
            // patchable again waits that long at most to find out.
            self.skip = pause(self.refused);
            self.write();
        }
    }

    /// The size from which this link's edit is not tried, for a patch as
    /// large having lost: asked before the changed inputs are read, where
    /// their sizes alone say as much. None for every 32nd link, which is
    /// tried whatever its size: `large` then says the same of it.
    pub fn learned(mut self) -> Option<u64> {
        if self.lost == 0 {
            return None;
        }
        self.stopped = (self.stopped + 1) % 32;
        self.write();
        *lock(&TRIED) = Some(self.stopped == 0);
        (self.stopped != 0).then_some(u64::from(self.lost) << 10)
    }

    /// Whether an edit of `bytes` is as large as one whose patch lost:
    /// then it is not tried, but for every 32nd link.
    pub fn large(&mut self, bytes: usize) -> bool {
        EDIT.store(bytes, std::sync::atomic::Ordering::Relaxed);
        if self.lost == 0 || bytes >> 10 < self.lost as usize {
            return false;
        }
        // `learned` counted this link already, if it was asked.
        lock(&TRIED).map_or_else(
            || {
                self.stopped = (self.stopped + 1) % 32;
                self.write();
                self.stopped != 0
            },
            |tried| !tried,
        )
    }

    /// A patch was made, in `took`.
    pub fn placed(mut self, took: Duration) {
        if let Some(link) = link().as_mut() {
            link.2 = true;
        }
        let size = u32::try_from(EDIT.load(std::sync::atomic::Ordering::Relaxed) >> 10).unwrap_or(u32::MAX);
        if self.full != 0 && took > Duration::from_millis(self.full.into()) + COSTLY {
            // (An edit that was not measured has no size to remember.)
            self.lost = if self.lost == 0 || size == 0 { self.lost.max(size) } else { self.lost.min(size) };
            return self.refused(took.max(COSTLY));
        }
        // A template this patch laid out again is one to lay out again.
        let template = TEMPLATE.load(std::sync::atomic::Ordering::Relaxed) && self.template != 0;
        // An object that is patched after all is tried the next time too.
        let edited = lock(&EDITED);
        let known = self.outgrown.len();
        self.outgrown.retain(|(object, _)| !edited.contains(object));
        if self.refused != 0 || self.lost != 0 && size >= self.lost || template || known != self.outgrown.len() {
            (self.refused, self.skip) = (0, 0);
            self.lost = if size >= self.lost { 0 } else { self.lost };
            self.template = if template { 0 } else { self.template };
            self.write();
        }
    }

    /// A link in full was made, in `took`.
    pub(crate) fn linked(mut self, took: Duration) {
        self.full = u32::try_from(took.as_millis()).unwrap_or(u32::MAX).max(1);
        self.write();
    }
}

/// When this process's link began to look for a patch, what the attempt
/// took before it was refused, and whether a patch was made instead.
static LINK: Mutex<Option<(Instant, Duration, bool)>> = Mutex::new(None);

/// Whether this process's link is one tried whatever its edit's size, once
/// `Record::learned` has said.
static TRIED: Mutex<Option<bool>> = Mutex::new(None);

fn lock<T>(of: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    of.lock().unwrap_or_else(|poisoned| poisoned.into_inner())
}

/// Whether this process's link set out to lay a thread-local template out
/// again.
static TEMPLATE: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// The objects this process's link found changed, each by a hash of its key.
static EDITED: Mutex<Vec<u64>> = Mutex::new(Vec::new());

/// The bytes of the objects this process's link found changed.
static EDIT: std::sync::atomic::AtomicUsize = std::sync::atomic::AtomicUsize::new(0);

fn link() -> std::sync::MutexGuard<'static, Option<(Instant, Duration, bool)>> {
    lock(&LINK)
}

/// Whether this process's link is one [`Record::rests`] said rests.
static RESTING: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Count this link, which no patch in place served, as one not tried, if
/// it rests.
pub fn rested(cache: Option<&Path>) {
    if RESTING.swap(false, std::sync::atomic::Ordering::Relaxed) {
        Record::of(cache).skips();
    }
}

#[cfg(test)]
fn rested_at(cache: &Path) {
    RESTING.store(false, std::sync::atomic::Ordering::Relaxed);
    Record::at(Some(cache)).skips();
}

/// A link that may be patched begins: it is measured from here.
pub fn begin() -> Instant {
    link().get_or_insert_with(|| (Instant::now(), Duration::ZERO, false)).0
}

/// The link is done. If it ran in full, what that took, less the attempt
/// at a patch before it, is noted beside `cache` for the next patch to be
/// measured against.
pub fn linked(cache: Option<&Path>) {
    if let Some((began, attempt, false)) = link().take() {
        Record::of(cache).linked(began.elapsed().saturating_sub(attempt));
    }
}

#[cfg(test)]
mod tests {
    use super::{COSTLY, Record};

    #[test]
    fn a_template_not_laid_out_again_is_told_so_at_once_for_a_while() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::at(Some(&cache));
        assert!(!of().template_waits());
        of().template_tried();
        // What else the record counts keeps it, and a record without it reads.
        of().refused(COSTLY);
        assert_eq!((0..40).filter(|_| of().template_waits()).count(), 32);
        let side = bald_input_cache_io::side_file(&cache, ".elf-refused");
        let bytes = std::fs::read(&side).unwrap();
        assert_eq!(bytes.len(), 24);
        std::fs::write(&side, &bytes[..20]).unwrap();
        assert!(!of().template_waits() && of().refused == 1);
        // A patch that lays the template out again after all forgets it.
        of().template_tried();
        of().placed(COSTLY);
        assert!(!of().template_waits());
    }

    #[test]
    fn an_object_whose_edit_reached_too_much_is_not_tried_for_a_while() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::at(Some(&cache));
        let edit = |key: &'static str| of().outgrew(std::iter::once(key));
        // Not one refused soon, nor for another reason.
        assert!(!edit("wide.o"));
        of().refused_for(COSTLY, "what moves reaches 74 objects, more than 64");
        of().refused_for(4 * COSTLY, "an edited script-provided binding needs a full link");
        assert!(!edit("wide.o"));
        of().refused_for(4 * COSTLY, "what moves reaches 74 objects, more than 64");
        // Its next 32 edits are not tried; another object's are, however
        // many such refusals came in a row.
        (0..3).for_each(|_| of().refused_for(4 * COSTLY, "what moves reaches 74 objects, more than 64"));
        assert!(of().skips().is_none());
        assert!(!edit("other.o"));
        assert!(edit("wide.o"));
        of().refused_for(4 * COSTLY, "what moves reaches 74 objects, more than 64");
        assert_eq!((0..40).filter(|_| edit("wide.o")).count(), 32);
        // Refused again, it waits again, until a patch of it is made.
        of().refused_for(4 * COSTLY, "thread-local data that changes reaches 65 MiB of objects");
        assert!(edit("wide.o"));
        of().placed(COSTLY);
        assert!(!edit("wide.o"));
        assert_eq!(std::fs::read(bald_input_cache_io::side_file(&cache, ".elf-refused")).unwrap().len(), 24);
    }

    #[test]
    fn all_but_the_last_link_not_tried_rest() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::at(Some(&cache));
        assert!(of().rests().is_none());
        let link = || of().rests().inspect(|_| super::rested_at(&cache));
        // Of four links not to try, or eight, none rests.
        for skipped in [4, 8] {
            (0..if skipped == 4 { 3 } else { 1 }).for_each(|_| of().refused(COSTLY));
            assert!(of().rests().is_none());
            assert_eq!((0..9).filter(|_| of().skips().is_some()).count(), skipped);
        }
        // Of sixteen, fifteen rest, and the last keeps what a patch needs.
        of().refused(COSTLY);
        assert_eq!((0..17).filter_map(|_| link()).collect::<Vec<_>>(), (1..16).rev().collect::<Vec<_>>());
        // One that rests and is patched in place is not counted.
        assert_eq!(of().skips(), Some((5, 0)));
        assert!(of().rests().is_none() && of().skips().is_none());
    }

    #[test]
    fn links_no_patch_serves_are_spaced_and_one_that_is_starts_over() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::at(Some(&cache));
        // Three in a row, then four and eight that are counted off as they
        // come, each followed by one more that is not served.
        (0..3).for_each(|_| of().unserved());
        for skipped in [4, 8] {
            assert!(of().rests().is_none());
            (0..skipped).for_each(|_| of().unserved());
            assert!(of().skips().is_none());
            of().unserved();
        }
        // Then sixteen, which rest but for the last.
        assert_eq!(of().rests(), Some(15));
        // Served: the next are tried.
        of().served();
        assert!(of().rests().is_none() && of().skips().is_none());
    }

    #[test]
    fn refusals_in_a_row_space_the_attempts_out() {
        let dir = tempfile::tempdir().unwrap();
        let cache = dir.path().join("out.bald-cache");
        let of = || Record::at(Some(&cache));
        // Quick refusals never count; three costly ones skip four links.
        of().refused(COSTLY / 2);
        assert!(of().skips().is_none());
        for _ in 0..3 {
            assert!(of().skips().is_none());
            of().refused(COSTLY);
        }
        assert_eq!(
            (0..5).map(|_| of().skips()).collect::<Vec<_>>(),
            [Some((3, 3)), Some((3, 2)), Some((3, 1)), Some((3, 0)), None]
        );
        // Refused again: twice as many each time, and no more than 64.
        for skipped in [8, 16, 32, 64, 64] {
            of().refused(COSTLY);
            assert_eq!((0..80).filter(|_| of().skips().is_some()).count(), skipped);
        }
        // A patch starts over.
        of().placed(COSTLY);
        of().refused(COSTLY);
        assert!(of().skips().is_none());
        // One slower than the link in full is no better than a refusal.
        of().linked(COSTLY * 2);
        // (By 50 ms or more: less is no loss to count, and starts over.)
        of().placed(COSTLY * 3);
        for _ in 0..3 {
            assert!(of().skips().is_none());
            of().placed(COSTLY * 4 - COSTLY / 2);
        }
        assert_eq!(of().skips(), Some((3, 3)));
        of().placed(COSTLY);
        assert!(of().skips().is_none());
        // One attempt at more than twice the link's time is enough.
        of().refused(COSTLY * 5);
        assert_eq!(of().skips(), Some((3, 3)));
        of().placed(COSTLY);
        of().placed(COSTLY * 5);
        assert_eq!(of().skips(), Some((3, 3)));
        of().placed(COSTLY);
        // An edit as large as one whose patch lost is not tried, but for
        // every 32nd; a smaller one is, and a large one that wins forgets.
        assert!(!of().large(8 << 20));
        of().placed(COSTLY * 5);
        assert!(!of().large(4 << 20));
        of().placed(COSTLY);
        let stopped = |bytes: usize| (0..64).filter(|_| of().large(bytes)).count();
        assert_eq!((stopped(8 << 20), stopped(9 << 20), stopped((8 << 20) - 1024)), (62, 62, 0));
        assert_eq!((0..32).map(|_| of().large(16 << 20)).collect::<Vec<_>>(), [vec![true; 31], vec![false]].concat());
        of().placed(COSTLY);
        assert_eq!(stopped(8 << 20), 0);
        // Asked before the inputs are read, the size stands for 31 links
        // of 32, and `large` says of each what was said then.
        of().placed(COSTLY * 5);
        assert_eq!(of().learned(), Some(8 << 20));
        assert!(of().large(8 << 20) && !of().large(7 << 20));
        assert_eq!((0..31).filter_map(|_| of().learned()).count(), 30);
        assert!(!of().large(8 << 20));
    }
}
