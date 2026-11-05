//! First visits always qualify; replay name flags only when a group rescans.
use super::GroupPasses;
use bald_input_types::LazySym;
use bald_resolve_group_growing::{Event, Reference, WEAK_ONLY, note_reference};
use bald_resolve_lazy_table::{EntryRef, LazyTable};
use bald_resolve_scan_order::Visit;
use std::borrow::Cow;

#[cfg(test)]
mod tests;

#[derive(Clone, Default)]
pub(super) struct Deferred<'link> {
    frontier: usize,
    events: Vec<(usize, Visit, &'link [u8], Replayed)>,
}

/// An event replayed once a group rescans.
#[derive(Clone, Copy)]
enum Replayed {
    Eager(Event),
    /// A strong reference whose name was already defined when its member
    /// was extracted: it grows the list only for a name seen weakly so far.
    DefinedReference,
}

impl<'link> GroupPasses<'link> {
    pub(super) fn defer_until_rescan(&mut self, visit: Visit) -> bool {
        let Some(deferred) = &mut self.deferred else {
            return false;
        };
        // Visits can move backwards when codegen releases another reference.
        // Capture the monotonically growing eager frontier, rather than
        // sorting extracted events by their original input positions.
        if self.eager.get(deferred.frontier).is_some_and(|(at, _, _)| *at <= visit) {
            deferred.frontier = if self.eager.last().is_some_and(|(at, _, _)| *at <= visit) {
                self.eager.len()
            } else {
                deferred.frontier + self.eager[deferred.frontier..].partition_point(|(at, _, _)| *at <= visit)
            };
        }
        if visit.group_pass().1 == 0 {
            return true;
        }
        let deferred = self.deferred.take().unwrap();
        self.flags.reserve(deferred.frontier + deferred.events.len());
        for (frontier, at, name, kind) in deferred.events {
            self.consume_eager(frontier);
            self.replay_event(at, name, kind);
        }
        self.consume_eager(deferred.frontier);
        false
    }

    fn consume_eager(&mut self, frontier: usize) {
        while self.read < frontier {
            let (at, name, kind) = &mut self.eager[self.read];
            let (at, name, kind) = (*at, std::mem::take(name).bytes, *kind);
            self.replay_event(at, name, Replayed::Eager(kind));
            self.read += 1;
        }
    }

    fn replay_event(&mut self, at: Visit, name: &'link [u8], kind: Replayed) {
        let flags = self.flags.entry(Cow::Borrowed(name)).or_default();
        let grows = match kind {
            Replayed::Eager(event) => event.note(flags),
            Replayed::DefinedReference => *flags & WEAK_ONLY != 0 && note_reference(flags, Reference::Strong),
        };
        if grows {
            self.changed.insert(at.group_pass());
        }
    }

    pub(super) fn defer_extracted<R: Fn(&[u8]) -> Option<&'link [u8]>>(
        &mut self,
        lazy: &LazyTable,
        visit: Visit,
        symbols: &[LazySym<'link>],
        entries: &[Option<EntryRef<'_>>],
        rename: &R,
    ) -> bool {
        let Some(deferred) = &mut self.deferred else {
            return false;
        };
        let mut add = |name, kind| deferred.events.push((deferred.frontier, visit, name, kind));
        let event = Replayed::Eager;
        for symbol in symbols {
            if let LazySym::WeakUndef(name) = symbol {
                add(rename(name).unwrap_or(name), event(Event::WeakReference));
            }
        }
        for (symbol, entry) in symbols.iter().zip(entries) {
            match symbol {
                LazySym::Common(name) => add(name, event(Event::Common)),
                LazySym::StrongUndef(name) => {
                    // Freeze the lazy state at extraction time. Weak-only
                    // promotion still depends on the preceding replayed flags.
                    let kind = if entry.is_none_or(|entry| !entry.definition_state(lazy).is_defined()) {
                        event(Event::StrongReference)
                    } else {
                        Replayed::DefinedReference
                    };
                    add(rename(name).unwrap_or(name), kind);
                }
                LazySym::WeakUndef(_) | LazySym::Def(_) | LazySym::StrongDef(_) => {}
            }
        }
        for symbol in symbols {
            if let LazySym::Def(name) | LazySym::StrongDef(name) = symbol {
                add(
                    name,
                    event(if matches!(symbol, LazySym::Def(_)) {
                        Event::WeakDefinition
                    } else {
                        Event::StrongDefinition
                    }),
                );
            }
        }
        true
    }
}
