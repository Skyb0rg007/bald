//! The member replay with only its steering events replayed serially.
//!
//! Every member loaded before an input position is expanded ahead of that
//! position's names, and an event can only load a member loaded at or
//! before the current position. So a key whose first defining member is
//! loaded in epoch D (after the previous name position, up to and including
//! this one) can load it only in epoch D, or in D + 1 while the leftovers of
//! D are expanded. Events emitted surely before epoch D starts only set its
//! flags, which a parallel pass folds in; events of later epochs cannot
//! matter. The serial replay then visits only the remaining local events,
//! records the emitted order as runs, and a parallel first-occurrence pass
//! ranks those runs exactly as the full serial replay would.
use super::{DEMANDED, Entry, Insertion, LOADS, NONE, Table, kind};
use bald_input_types::FileRef;
use rayon::prelude::*;
use std::ops::Range;
use std::sync::atomic::{AtomicBool, AtomicU8, AtomicU32, AtomicU64, Ordering::Relaxed};

/// One name position, and the members loaded after the previous one up to
/// and including it; a final epoch at `usize::MAX` takes any later members.
struct Epoch {
    position: usize,
    names: Range<usize>,
    members: Range<usize>,
}

/// A run of emitted names (`member == NONE`) or one member's symbols.
#[derive(Clone, Copy)]
struct Run {
    member: u32,
    from: u32,
    to: u32,
}

struct Replay<'r, 'a> {
    table: &'r Table,
    members: &'r [(usize, FileRef<'a>)],
    member_keys: &'r [Vec<u32>],
    /// Each member's local events, as symbol indices.
    member_events: Vec<Vec<u32>>,
    emitted: Vec<bool>,
    flags: Vec<u8>,
    stack: Vec<(usize, usize)>,
}

/// Rank the replay with parallel passes, or `false` (leaving `table`
/// untouched) when the inputs are outside what it handles.
pub(super) fn replay<'a>(
    table: &mut Table,
    keys: &[u32],
    names: &[Entry],
    members: &[(usize, FileRef<'a>)],
    member_keys: &[Vec<u32>],
) -> bool {
    let total = names.len() + member_keys.iter().map(Vec::len).sum::<usize>();
    if total >= (u32::MAX - 1) as usize
        || members.len() >= NONE as usize
        || !members.par_windows(2).all(|pair| pair[0].0 <= pair[1].0)
    {
        return false;
    }
    let Some(epochs) = epochs(names, members) else {
        return false;
    };
    let mut member_epoch = vec![0u32; members.len()];
    for (index, epoch) in epochs.iter().enumerate() {
        member_epoch[epoch.members.clone()].fill(index as u32);
    }
    let slots = &table.slots;
    let flags: Vec<AtomicU8> = slots.par_iter().map(|slot| AtomicU8::new(slot.steering & DEMANDED)).collect();
    // `Some(true)`: replay it; `Some(false)`: it precedes the definition's epoch.
    let classify = |key: u32, kind: Insertion, epoch: u32, member: bool| -> bool {
        let bit = kind.steering();
        if bit == 0 || key == NONE {
            return false;
        }
        let definition = slots[key as usize].definition;
        if definition == NONE {
            return false;
        }
        let home = member_epoch[definition as usize];
        // A member of epoch e is emitted in e or e + 1; a name in its own.
        let (earliest, latest) = if member { (epoch, epoch + 1) } else { (epoch, epoch) };
        if latest < home {
            // Hot keys recur everywhere: write only a missing bit.
            let flags = &flags[key as usize];
            if flags.load(Relaxed) & bit == 0 {
                flags.fetch_or(bit, Relaxed);
            }
            false
        } else {
            earliest <= home + 1
        }
    };
    let name_events: Vec<Vec<u32>> = (epochs.par_iter().enumerate())
        .map(|(index, epoch)| {
            (epoch.names.clone())
                .filter(|&at| classify(keys[at], names[at].1, index as u32, false))
                .map(|at| at as u32)
                .collect()
        })
        .collect();
    let member_events: Vec<Vec<u32>> = (members.par_iter().zip(member_keys).zip(&member_epoch))
        .map(|(((_, file), keys), &epoch)| {
            (file.symbols[file.first_global..].iter().zip(keys).enumerate())
                .filter(|&(_, (symbol, &key))| {
                    classify(key, kind(symbol.is_undef(), symbol.binding() == 2), epoch, true)
                })
                .map(|(at, _)| at as u32)
                .collect()
        })
        .collect();
    let mut replay = Replay {
        table,
        members,
        member_keys,
        member_events,
        emitted: vec![false; members.len()],
        flags: flags.into_iter().map(AtomicU8::into_inner).collect(),
        stack: Vec::new(),
    };
    let mut runs = Vec::new();
    let mut next_member = 0;
    for (epoch, events) in epochs.iter().zip(&name_events) {
        let position = epoch.position;
        while next_member < members.len() && members[next_member].0 < position {
            if !replay.emitted[next_member] {
                replay.emitted[next_member] = true;
                replay.expand(next_member, position, &mut runs);
            }
            next_member += 1;
        }
        let deferred = names.get(epoch.names.start).is_some_and(|entry| entry.2);
        let mut from = epoch.names.start as u32;
        if deferred {
            runs.push(Run { member: NONE, from, to: epoch.names.end as u32 });
            from = epoch.names.end as u32;
        }
        for &at in events {
            if let Some(member) = replay.load(keys[at as usize], names[at as usize].1, position) {
                if !deferred {
                    runs.push(Run { member: NONE, from, to: at + 1 });
                    from = at + 1;
                }
                replay.expand(member, position, &mut runs);
            }
        }
        if from < epoch.names.end as u32 {
            runs.push(Run { member: NONE, from, to: epoch.names.end as u32 });
        }
    }
    for member in 0..members.len() {
        if !replay.emitted[member] {
            replay.emitted[member] = true;
            replay.expand(member, usize::MAX, &mut runs);
        }
    }
    drop(replay);
    let runs: Vec<&[u32]> = (runs.iter())
        .map(|run| {
            let keys = if run.member == NONE { keys } else { &member_keys[run.member as usize] };
            &keys[run.from as usize..run.to as usize]
        })
        .collect();
    rank(table, &runs, |&key| key);
    true
}

/// The epochs, or `None` when the names' positions are not in order.
fn epochs(names: &[Entry], members: &[(usize, FileRef<'_>)]) -> Option<Vec<Epoch>> {
    // Name groups: one sequential parallel scan, not a search per group,
    // which also proves the positions never decrease.
    let backwards = AtomicBool::new(false);
    let starts: Vec<usize> = (0..names.len())
        .into_par_iter()
        .filter(|&at| {
            if at == 0 {
                return true;
            }
            let (previous, position) = (names[at - 1].0, names[at].0);
            if position < previous {
                backwards.store(true, Relaxed);
            }
            position != previous
        })
        .collect();
    if backwards.into_inner() {
        return None;
    }
    let mut epochs = Vec::with_capacity(starts.len() + 1);
    let mut member = 0;
    for (index, &start) in starts.iter().enumerate() {
        let end = starts.get(index + 1).copied().unwrap_or(names.len());
        let position = names[start].0 as usize;
        let last = member + gallop(&members[member..], |m| m.0 <= position);
        epochs.push(Epoch { position, names: start..end, members: member..last });
        member = last;
    }
    if member < members.len() {
        let end = names.len();
        epochs.push(Epoch { position: usize::MAX, names: end..end, members: member..members.len() });
    }
    Some(epochs)
}

/// `partition_point` searching from the front, for short leading groups.
fn gallop<T>(items: &[T], before: impl Fn(&T) -> bool) -> usize {
    let mut end = 1;
    while end < items.len() && before(&items[end - 1]) {
        end *= 2;
    }
    let start = end / 2;
    let end = end.min(items.len());
    start + items[start..end].partition_point(before)
}

impl Replay<'_, '_> {
    /// The member this event loads now, if any (marking it emitted).
    fn load(&mut self, key: u32, kind: Insertion, position: usize) -> Option<usize> {
        let flags = &mut self.flags[key as usize];
        *flags |= kind.steering();
        let definition = self.table.slots[key as usize].definition as usize;
        (*flags == LOADS && !self.emitted[definition] && self.members[definition].0 <= position).then(|| {
            self.emitted[definition] = true;
            definition
        })
    }

    /// Expand `member` and everything it loads, depth first, as the serial
    /// pending stack does.
    fn expand(&mut self, member: usize, position: usize, runs: &mut Vec<Run>) {
        runs.push(Run { member: member as u32, from: 0, to: self.member_keys[member].len() as u32 });
        self.stack.push((member, 0));
        while let Some((member, next)) = self.stack.pop() {
            let file = self.members[member].1;
            let symbols = &file.symbols[file.first_global..];
            for cursor in next..self.member_events[member].len() {
                let at = self.member_events[member][cursor] as usize;
                let symbol = &symbols[at];
                let key = self.member_keys[member][at];
                if let Some(found) = self.load(key, kind(symbol.is_undef(), symbol.binding() == 2), position) {
                    self.stack.push((member, cursor + 1));
                    runs.push(Run { member: found as u32, from: 0, to: self.member_keys[found].len() as u32 });
                    self.stack.push((found, 0));
                    break;
                }
            }
        }
    }
}

/// Rank, after any already ranked, each global by its first occurrence in
/// the runs' concatenation.
pub(super) fn rank<T: Sync>(table: &mut Table, runs: &[&[T]], key: impl Fn(&T) -> u32 + Sync) {
    const PIECE: usize = 1 << 14;
    let globals = table.globals;
    // Pieces of at most PIECE keys: (run, range within it, first index).
    let mut pieces = Vec::new();
    let mut offset = 1u32;
    for (index, run) in runs.iter().enumerate() {
        let len = run.len();
        for start in (0..len).step_by(PIECE) {
            let end = len.min(start + PIECE);
            pieces.push((index, start..end, offset));
            offset += (end - start) as u32;
        }
    }
    let piece_keys = |(run, range, _): &(usize, Range<usize>, u32)| &runs[*run][range.clone()];
    // 0 marks a global ranked already; occurrences count from 1.
    let first: Vec<AtomicU32> = (table.slots[..globals].par_iter())
        .map(|slot| AtomicU32::new(if slot.rank == NONE { NONE } else { 0 }))
        .collect();
    pieces.par_iter().for_each(|piece| {
        for (index, item) in (piece.2..).zip(piece_keys(piece)) {
            let key = key(item);
            // Hot keys recur everywhere: write only an earlier index.
            if let Some(first) = first.get(key as usize)
                && index < first.load(Relaxed)
            {
                first.fetch_min(index, Relaxed);
            }
        }
    });
    // Ranks follow first occurrences in index order: mark each global's
    // first index in a bitmap, then a global's rank counts the marks before
    // its own, read from per-word prefix counts.
    let words: Vec<AtomicU64> =
        (0..(offset as usize).div_ceil(64)).into_par_iter().map(|_| AtomicU64::new(0)).collect();
    first.par_iter().for_each(|first| {
        let index = first.load(Relaxed);
        if index != NONE && index != 0 {
            words[index as usize / 64].fetch_or(1 << (index % 64), Relaxed);
        }
    });
    let words: Vec<u64> = words.into_iter().map(AtomicU64::into_inner).collect();
    let mut before = Vec::with_capacity(words.len());
    let mut next = table.next;
    for word in &words {
        before.push(next);
        next += word.count_ones();
    }
    (table.slots[..globals].par_iter_mut().zip(first)).for_each(|(slot, first)| {
        let index = first.into_inner();
        if index != NONE && index != 0 {
            let (word, bit) = (index as usize / 64, index % 64);
            slot.rank = before[word] + (words[word] & ((1u64 << bit) - 1)).count_ones();
        }
    });
    table.next = next;
}
