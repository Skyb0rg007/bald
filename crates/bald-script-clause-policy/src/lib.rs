//! Frontend contracts for repeated and ordered linker-script clauses.
//!
//! Script commands are reduced to compact scalar fields early. Before an
//! occurrence is folded into such a field, its cardinality, order and
//! precedence must be checked against the frontend that wrote the contract.
//! Parsers keep their own token handling; the policy itself lives here so
//! that clauses with the same contract share one implementation.

pub mod constraints;

/// Which occurrence of a repeated scalar clause survives the reduction.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Keep {
    First,
    Last,
}

impl Keep {
    /// Fold `value` into `slot`. The discarded occurrence is returned, so a
    /// caller can still evaluate or diagnose it where the frontend does.
    #[must_use = "a discarded occurrence may still need its diagnostics"]
    pub fn offer<T>(self, slot: &mut Option<T>, value: T) -> Option<T> {
        match self {
            Keep::First if slot.is_some() => Some(value),
            Keep::First | Keep::Last => slot.replace(value),
        }
    }
}

/// Clauses that may repeat and are reduced to one value.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Repeated {
    /// `ENTRY(symbol)`, within and across scripts. GNU's `lang_add_entry`
    /// overwrites a script entry; LLD's `readEntry` keeps the first.
    Entry,
    /// `OUTPUT(file)`: `lang_add_output` and LLD both keep the first.
    Output,
    /// `OUTPUT_FORMAT(...)`, including its raw-image names: GNU sets
    /// `output_target` once from a script, LLD checks only the first.
    OutputFormat,
    /// `FLAGS(n)` and `AT(address)` in one PHDRS declaration. GNU's
    /// right-recursive `phdr_qualifiers` leaves the first occurrence in
    /// place; LLD assigns each in turn.
    PhdrAttribute,
}

impl Repeated {
    pub const fn keep(self, lld: bool) -> Keep {
        match (self, lld) {
            (Repeated::Entry, false) | (Repeated::PhdrAttribute, true) => Keep::Last,
            (Repeated::Entry, true)
            | (Repeated::Output | Repeated::OutputFormat, _)
            | (Repeated::PhdrAttribute, false) => Keep::First,
        }
    }
}

/// Optional clauses with a fixed relative order, such as output-section
/// header options, trailers and OVERLAY header options. Each clause names
/// its stage; stages must not decrease, and only repeatable stages (PHDR
/// membership) may occur more than once.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Sequence(u8);

impl Sequence {
    /// Accept a clause at `stage`, or report that it is repeated/misordered.
    pub fn advance(&mut self, stage: u8, repeatable: bool) -> bool {
        if stage < self.0 || stage == self.0 && !repeatable {
            return false;
        }
        self.0 = stage;
        true
    }
    /// Whether a clause at `stage` has already been seen or overtaken.
    pub fn reached(self, stage: u8) -> bool {
        self.0 >= stage
    }
}

#[cfg(test)]
mod tests {
    use super::{Keep, Repeated, Sequence};

    #[test]
    fn keep_returns_the_discarded_occurrence() {
        let mut slot = None;
        assert_eq!(Keep::First.offer(&mut slot, 1), None);
        assert_eq!(Keep::First.offer(&mut slot, 2), Some(2));
        assert_eq!(slot, Some(1));
        assert_eq!(Keep::Last.offer(&mut slot, 3), Some(1));
        assert_eq!(slot, Some(3));
    }

    #[test]
    fn frontends_differ_only_where_references_do() {
        assert_eq!(Repeated::Entry.keep(false), Keep::Last);
        assert_eq!(Repeated::Entry.keep(true), Keep::First);
        assert_eq!(Repeated::PhdrAttribute.keep(false), Keep::First);
        assert_eq!(Repeated::PhdrAttribute.keep(true), Keep::Last);
        for lld in [false, true] {
            assert_eq!(Repeated::Output.keep(lld), Keep::First);
            assert_eq!(Repeated::OutputFormat.keep(lld), Keep::First);
        }
    }

    #[test]
    fn sequences_reject_repeats_and_regressions() {
        let mut sequence = Sequence::default();
        assert!(sequence.advance(1, false));
        assert!(!sequence.advance(1, false));
        assert!(sequence.advance(3, true));
        assert!(sequence.advance(3, true));
        assert!(!sequence.advance(2, false));
        assert!(sequence.reached(2));
        assert!(!sequence.reached(4));
    }
}
