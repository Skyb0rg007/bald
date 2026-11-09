//! Repeated plain references that LLD's ordered drain need not take up.
//!
//! A plain reference to a name that one archive provides extracts that
//! name's only provider, unless the name is defined or the provider live by
//! then. Whichever way an earlier such reference was decided, a later one to
//! the same name is decided as a no-op: the name is defined, the provider is
//! live, or the same default-version guard still blocks it. Chrome's link
//! queues 780,000 of these beside the 160,000 references that decide
//! anything.
use crate::QueueEntry;

/// The names with a plain reference pending no later than their provider.
pub struct Repeats {
    words: Vec<u64>,
}

impl Repeats {
    /// For name keys below `bound`; when not `enabled`, nothing is a repeat.
    pub fn new(enabled: bool, bound: usize) -> Self {
        Self { words: vec![0; if enabled { bound.div_ceil(64) } else { 0 }] }
    }

    /// Whether a reference is decided by its name alone: a reference that is
    /// blocked, hidden, a common upgrade, an option or expression root, or
    /// whose provider depends on the referrer is always taken up.
    #[inline]
    fn plain(entry: &QueueEntry<'_>) -> bool {
        !(entry.upgrade_common
            | entry.entry.multi()
            | entry.blocked
            | entry.local
            | entry.early
            | entry.expression
            | entry.late_expression)
    }

    /// Whether the reference `entry`, taken up at `at`, repeats an earlier
    /// one in the queue, and so need not be taken up. It is left as taking
    /// it up would leave it. Otherwise, a reference taken up when its
    /// provider is read is noted: every later reference to the name is
    /// taken up then or later. `bound` says whether other history binds the
    /// name, which keeps all its references.
    #[inline]
    pub fn skip(&mut self, entry: &mut QueueEntry<'_>, at: usize, bound: impl FnOnce() -> bool) -> bool {
        if self.words.is_empty() || !Self::plain(entry) {
            return false;
        }
        let key = entry.entry.key();
        let (word, bit) = (&mut self.words[key / 64], 1 << (key % 64));
        if *word & bit != 0 {
            if bound() {
                return false;
            }
            entry.after_provider = true;
            return true;
        }
        if at == entry.target() {
            *word |= bit;
        }
        false
    }
}
