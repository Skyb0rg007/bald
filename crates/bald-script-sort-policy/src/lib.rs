//! Frontend-specific section sort grammar and composed stable ordering.
use bald_script_sort_kind::{FileSort, SectionOrder, SortKind};
use std::cmp::Ordering;

// LLD: Default, None, Name, Alignment, Priority, Reverse, packed outer/inner.
// GNU's three reverse/alignment combinations occupy 64..=66.
pub fn section(chain: &[String], lld: bool) -> Result<SortKind, String> {
    let keys: Vec<u8> = chain
        .iter()
        .map(|word| match word.as_str() {
            "SORT" | "SORT_BY_NAME" => 2,
            "SORT_BY_ALIGNMENT" => 3,
            "SORT_BY_INIT_PRIORITY" => 4,
            "SORT_NONE" => 1,
            _ => 5,
        })
        .collect();
    if lld {
        return match keys.as_slice() {
            [1] => Ok(SortKind::None),
            [2] => Ok(SortKind::ByName),
            [3] => Ok(SortKind::ByAlignment),
            [outer] => Ok(SortKind::Lld {
                outer: operation(*outer),
                inner: None,
            }),
            [outer, inner] => Ok(SortKind::Lld {
                outer: operation(*outer),
                inner: Some(operation(*inner)),
            }),
            _ => Err("LLD section sorting permits at most two wrappers".into()),
        };
    }
    Ok(match keys.as_slice() {
        [1] | [1, 5] => SortKind::None,
        [2] | [2, 2] => SortKind::ByName,
        [3] | [3, 3] => SortKind::ByAlignment,
        [4] => SortKind::ByInitPriority,
        [2, 3] => SortKind::ByNameThenAlignment,
        [3, 2] => SortKind::ByAlignmentThenName,
        [5] | [5, 2] | [2, 5] | [2, 2, 5] => SortKind::ByNameReverse,
        [5, 4] | [4, 5] => SortKind::ByInitPriorityReverse,
        [3, 5] | [3, 3, 5] => SortKind::ByAlignmentWithReverse,
        [2, 3, 5] => SortKind::ByNameReverseThenAlignment,
        [3, 2, 5] => SortKind::ByAlignmentThenNameReverse,
        _ => {
            return Err(format!(
                "`{}(...)` is not a sort ld accepts",
                chain.join("(")
            ));
        }
    })
}

pub fn file(chain: &[String]) -> Result<FileSort, String> {
    let words: Vec<&str> = chain.iter().map(String::as_str).collect();
    Ok(match words.as_slice() {
        ["SORT_NONE"] | ["SORT_NONE", "REVERSE"] => FileSort::None,
        ["SORT" | "SORT_BY_NAME"] => FileSort::ByName,
        ["REVERSE"]
        | ["SORT" | "SORT_BY_NAME", "REVERSE"]
        | ["REVERSE", "SORT" | "SORT_BY_NAME"] => FileSort::ByNameReverse,
        _ => {
            return Err(format!(
                "`{}(...)` cannot order file names",
                chain.join("(")
            ));
        }
    })
}

/// Preserve original encounter order (or reverse it) when stable keys tie.
#[expect(clippy::wildcard_enum_match_arm)]
pub fn tie(kind: SortKind, order: Ordering) -> Ordering {
    let reverse = match kind {
        SortKind::Lld { outer, inner } => {
            outer != SectionOrder::None
                && ((outer == SectionOrder::Reverse) != (inner == Some(SectionOrder::Reverse)))
        }
        _ => false,
    };
    if reverse { order.reverse() } else { order }
}

fn operation(code: u8) -> SectionOrder {
    match code {
        2 => SectionOrder::Name,
        3 => SectionOrder::Alignment,
        4 => SectionOrder::Priority,
        5 => SectionOrder::Reverse,
        _ => SectionOrder::None,
    }
}

/// The description-wide summary of its per-pattern sorts: the first sorted
/// pattern's kind. Per-pattern entries stay authoritative; parsing and
/// `--sort-section` both derive the summary here, after the last change.
pub fn summary(pattern_sorts: &[(SortKind, bool)]) -> SortKind {
    pattern_sorts
        .iter()
        .map(|&(kind, _)| kind)
        .find(|kind| *kind != SortKind::None)
        .unwrap_or(SortKind::None)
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
            inner: Some(if by_alignment {
                SectionOrder::Alignment
            } else {
                SectionOrder::Name
            }),
        },
        SortKind::ByName if by_alignment => SortKind::ByNameThenAlignment,
        SortKind::ByAlignment if !by_alignment => SortKind::ByAlignmentThenName,
        SortKind::ByAlignmentWithReverse if !by_alignment => SortKind::ByAlignmentThenNameReverse,
        SortKind::ByNameReverse if by_alignment => SortKind::ByNameReverseThenAlignment,
        _ => kind,
    }
}
