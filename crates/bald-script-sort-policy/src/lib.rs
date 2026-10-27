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
pub fn tie(kind: SortKind, order: Ordering) -> Ordering {
    let reverse = match kind {
        SortKind::Composed(code) => {
            let (outer, inner) = (code & 7, (code >> 3) & 7);
            code < 64 && outer != 1 && ((outer == 5) != (inner == 5))
        }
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

pub fn compare(code: u8, a: (&[u8], u64), b: (&[u8], u64)) -> Ordering {
    let name = || a.0.cmp(b.0);
    let align = || b.1.cmp(&a.1);
    match code {
        64 => return name().reverse().then_with(align),
        65 => return align().then_with(|| name().reverse()),
        66 => return align(),
        _ => {}
    }
    let (outer, inner) = (code & 7, (code >> 3) & 7);
    if outer == 1 {
        return Ordering::Equal;
    }
    let key = |policy| match policy {
        2 => name(),
        3 => align(),
        4 => priority(a.0).cmp(&priority(b.0)),
        _ => Ordering::Equal,
    };
    if outer == inner {
        return key(outer);
    }
    if outer == 5 {
        key(inner).reverse()
    } else {
        key(outer).then_with(|| key(inner))
    }
}

fn priority(name: &[u8]) -> i64 {
    let Some(at) = name.iter().rposition(|&byte| byte == b'.') else {
        return 65536;
    };
    let value = std::str::from_utf8(&name[at + 1..])
        .ok()
        .and_then(|digits| digits.parse::<i32>().ok());
    match value {
        Some(value) if at == 6 && (name.starts_with(b".ctors") || name.starts_with(b".dtors")) => {
            65535 - i64::from(value)
        }
        value => i64::from(value.unwrap_or(65536)),
    }
}

pub fn command_line(kind: SortKind, alignment: bool) -> SortKind {
    match kind {
        SortKind::Lld { outer, inner: None } if outer != SectionOrder::None => SortKind::Lld {
            outer,
            inner: Some(if alignment {
                SectionOrder::Alignment
            } else {
                SectionOrder::Name
            }),
        },
        SortKind::Composed(code) if code < 64 && code & 7 != 1 && code >> 3 == 0 => {
            SortKind::Composed(code | ((if alignment { 3 } else { 2 }) << 3))
        }
        SortKind::Composed(64) => SortKind::ByNameReverseThenAlignment,
        SortKind::Composed(65) => SortKind::ByAlignmentThenNameReverse,
        SortKind::Composed(66) | SortKind::ByAlignmentWithReverse if !alignment => {
            SortKind::ByAlignmentThenNameReverse
        }
        SortKind::Composed(66) => SortKind::ByAlignmentWithReverse,
        SortKind::ByNameReverse if alignment => SortKind::ByNameReverseThenAlignment,
        _ => kind,
    }
}
