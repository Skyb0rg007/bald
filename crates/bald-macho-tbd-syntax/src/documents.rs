//! Which `---`-separated document of a YAML text stub each record is in.
//!
//! The stub parser and the install-name index both number documents with
//! this, so their indices agree.

/// What a record does to the document sequence.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Boundary {
    /// A blank record, which belongs to no document.
    Blank,
    /// `...`: the current document ends. The record holds nothing else.
    End,
    /// A `---` record opens a document. `closes` is the one before it.
    Explicit { closes: Option<usize> },
    /// The first record after `...` opens a document and belongs to it.
    AfterEnd { closes: Option<usize> },
    /// The first record of a stub without a leading `---` opens document 0.
    Implicit,
    /// Any other record of the open document.
    Body,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
enum State {
    /// No record read yet.
    #[default]
    Start,
    Open(usize),
    /// After `...`, before the next document; `last` is the one that ended.
    Ended {
        last: Option<usize>,
    },
}

/// Numbers the documents of a YAML text stub, record by record.
#[derive(Clone, Copy, Debug, Default)]
pub struct Documents {
    state: State,
}

impl Documents {
    /// Classify `line`, a record trimmed at its end, and move past it.
    pub fn advance(&mut self, line: &str) -> Boundary {
        if line.is_empty() {
            return Boundary::Blank;
        }
        let last = self.current();
        let next = last.map_or(0, |index| index + 1);
        if line == "..." {
            self.state = State::Ended { last };
            return Boundary::End;
        }
        let (state, boundary) = match self.state {
            _ if line.starts_with("---") => (State::Open(next), Boundary::Explicit { closes: last }),
            State::Start => (State::Open(0), Boundary::Implicit),
            State::Open(index) => (State::Open(index), Boundary::Body),
            State::Ended { .. } => (State::Open(next), Boundary::AfterEnd { closes: last }),
        };
        self.state = state;
        boundary
    }

    /// The open document, or the last one to end; None before the first.
    pub fn current(&self) -> Option<usize> {
        match self.state {
            State::Start => None,
            State::Open(index) => Some(index),
            State::Ended { last } => last,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn walk(text: &str) -> Vec<(Boundary, Option<usize>)> {
        let mut documents = Documents::default();
        text.lines().map(|line| (documents.advance(line), documents.current())).collect()
    }

    #[test]
    fn numbers_explicit_implicit_and_ended_documents() {
        assert_eq!(
            walk("a\n...\nb\n---\n\nc\n...\n---\nd"),
            [
                (Boundary::Implicit, Some(0)),
                (Boundary::End, Some(0)),
                (Boundary::AfterEnd { closes: Some(0) }, Some(1)),
                (Boundary::Explicit { closes: Some(1) }, Some(2)),
                (Boundary::Blank, Some(2)),
                (Boundary::Body, Some(2)),
                (Boundary::End, Some(2)),
                (Boundary::Explicit { closes: Some(2) }, Some(3)),
                (Boundary::Body, Some(3)),
            ]
        );
    }

    #[test]
    fn leading_blank_records_open_nothing() {
        assert_eq!(
            walk("\n--- !tapi-tbd\na"),
            [(Boundary::Blank, None), (Boundary::Explicit { closes: None }, Some(0)), (Boundary::Body, Some(0))]
        );
        assert_eq!(walk("...\na"), [(Boundary::End, None), (Boundary::AfterEnd { closes: None }, Some(0))]);
    }
}
