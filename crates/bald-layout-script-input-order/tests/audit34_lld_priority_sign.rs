//! Round-34 audit: LLD's SORT_BY_INIT_PRIORITY suffix parse.

use bald_layout_script_input_order::compare_sections;
use bald_script_sort_kind::{SectionOrder, SortKind};
use std::cmp::Ordering;

/// Severity: wrong-output (section order). Fixed.
/// Rule: LLD's `getPriority` reads the text after the last `.` with
/// `llvm::to_integer(..., int, 10)`, which accepts an optional `-` but no
/// `+`; anything it rejects is the default priority 65536, sorted after every
/// numbered section. So `.init_array.+7` sorts with the unnumbered
/// `.init_array`, after `.init_array.100` (ld.lld 18 and 23).
/// Repro: `SORT_BY_INIT_PRIORITY(.init_array.*)` over `.init_array.100` and
/// `.init_array.+7`: ld.lld places `.+7` last; bald as ld.lld placed it first
/// (priority 7), because Rust's `str::parse::<i32>` accepts a leading `+`.
/// Offender: `bald-layout-script-input-order/src/lib.rs` `lld_priority`.
#[test]
fn lld_priority_rejects_a_plus_sign() {
    let kind = SortKind::Lld { outer: SectionOrder::Priority, inner: None };
    assert_eq!(compare_sections(kind, (b".init_array.+7", 1), (b".init_array.100", 1)), Ordering::Greater);
    assert_eq!(compare_sections(kind, (b".init_array.+7", 1), (b".init_array", 1)), Ordering::Equal);
    assert_eq!(compare_sections(kind, (b".init_array.-3", 1), (b".init_array.0", 1)), Ordering::Less);
}
