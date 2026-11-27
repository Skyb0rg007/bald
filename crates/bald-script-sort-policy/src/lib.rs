//! Frontend-specific section sort grammar and composed stable ordering.
use bald_script_sort_kind::{FileSort, SectionOrder, SortKind, SortWord};
use std::cmp::Ordering;

// LLD: Default, None, Name, Alignment, Priority, Reverse, packed outer/inner.
// GNU's three reverse/alignment combinations occupy 64..=66.
pub fn section(chain: &[SortWord], lld: bool) -> Result<SortKind, String> {
    use SectionOrder::{Alignment as A, Name as N, None as X, Priority as P, Reverse as R};
    let keys: Vec<SectionOrder> = chain.iter().map(|&word| operation(word)).collect();
    if lld {
        return match keys.as_slice() {
            [X] => Ok(SortKind::None),
            [N] => Ok(SortKind::ByName),
            [A] => Ok(SortKind::ByAlignment),
            [outer] => Ok(SortKind::Lld { outer: *outer, inner: None }),
            [outer, inner] => Ok(SortKind::Lld { outer: *outer, inner: Some(*inner) }),
            _ => Err("LLD section sorting permits at most two wrappers".into()),
        };
    }
    Ok(match keys.as_slice() {
        [X] | [X, R] => SortKind::None,
        [N] | [N, N] => SortKind::ByName,
        [A] | [A, A] => SortKind::ByAlignment,
        [P] => SortKind::ByInitPriority,
        [N, A] => SortKind::ByNameThenAlignment,
        [A, N] => SortKind::ByAlignmentThenName,
        [R] | [R, N] | [N, R] | [N, N, R] => SortKind::ByNameReverse,
        [R, P] | [P, R] => SortKind::ByInitPriorityReverse,
        [A, R] | [A, A, R] => SortKind::ByAlignmentWithReverse,
        [N, A, R] => SortKind::ByNameReverseThenAlignment,
        [A, N, R] => SortKind::ByAlignmentThenNameReverse,
        _ => {
            return Err(format!("`{}(...)` is not a sort ld accepts", spelled(chain)));
        }
    })
}

fn spelled(chain: &[SortWord]) -> String {
    chain.iter().map(|word| word.keyword()).collect::<Vec<_>>().join("(")
}

pub fn file(chain: &[SortWord]) -> Result<FileSort, String> {
    use SortWord::{Reverse, Sort, SortByName, SortNone};
    Ok(match chain {
        [SortNone] | [SortNone, Reverse] => FileSort::None,
        [Sort | SortByName] => FileSort::ByName,
        [Reverse] | [Sort | SortByName, Reverse] | [Reverse, Sort | SortByName] => FileSort::ByNameReverse,
        _ => {
            return Err(format!("`{}(...)` cannot order file names", spelled(chain)));
        }
    })
}

/// Preserve original encounter order (or reverse it) when stable keys tie.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn tie(kind: SortKind, order: Ordering) -> Ordering {
    let reverse = match kind {
        SortKind::Lld { outer, inner } => {
            outer != SectionOrder::None && ((outer == SectionOrder::Reverse) != (inner == Some(SectionOrder::Reverse)))
        }
        _ => false,
    };
    if reverse { order.reverse() } else { order }
}

fn operation(word: SortWord) -> SectionOrder {
    match word {
        SortWord::Sort | SortWord::SortByName => SectionOrder::Name,
        SortWord::SortByAlignment => SectionOrder::Alignment,
        SortWord::SortByInitPriority => SectionOrder::Priority,
        SortWord::Reverse => SectionOrder::Reverse,
        SortWord::SortNone => SectionOrder::None,
    }
}

/// The description-wide summary of its per-pattern sorts: the first sorted
/// pattern's kind. Per-pattern entries stay authoritative; parsing and
/// `--sort-section` both derive the summary here, after the last change.
pub fn summary(pattern_sorts: &[(SortKind, bool)]) -> SortKind {
    pattern_sorts.iter().map(|&(kind, _)| kind).find(|kind| *kind != SortKind::None).unwrap_or(SortKind::None)
}

/// `--sort-section` applied to one pattern's sort, as GNU's
/// `update_wild_statements` (sorted kind plus reversed flag) and LLD's
/// "command line is the inner sort" rule do. `SORT_NONE` patterns (`none`)
/// are never changed by either frontend, whatever their neighbours are.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn with_command_line(kind: SortKind, none: bool, by_alignment: bool) -> SortKind {
    if none {
        return kind;
    }
    match kind {
        SortKind::None if by_alignment => SortKind::ByAlignment,
        SortKind::None => SortKind::ByName,
        SortKind::Lld { outer, inner: None } if outer != SectionOrder::None => SortKind::Lld {
            outer,
            inner: Some(if by_alignment { SectionOrder::Alignment } else { SectionOrder::Name }),
        },
        SortKind::ByName if by_alignment => SortKind::ByNameThenAlignment,
        SortKind::ByAlignment if !by_alignment => SortKind::ByAlignmentThenName,
        SortKind::ByAlignmentWithReverse if !by_alignment => SortKind::ByAlignmentThenNameReverse,
        SortKind::ByNameReverse if by_alignment => SortKind::ByNameReverseThenAlignment,
        _ => kind,
    }
}
