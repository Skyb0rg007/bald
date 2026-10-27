//! How a linker script orders the input sections and files a spec matches.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum SectionOrder {
    None,
    Name,
    Alignment,
    Priority,
    Reverse,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SortKind {
    /// Input order (command line, then section index).
    #[default]
    None,
    /// `SORT` / `SORT_BY_NAME`: by input section name.
    ByName,
    /// `SORT_BY_ALIGNMENT`: strictest alignment first.
    ByAlignment,
    ByAlignmentWithReverse,
    /// `SORT_BY_INIT_PRIORITY`: by the numeric `.init_array.NNN` priority.
    ByInitPriority,
    /// `SORT_BY_NAME(SORT_BY_ALIGNMENT(...))`: by name, then descending alignment.
    ByNameThenAlignment,
    /// `SORT_BY_ALIGNMENT(SORT_BY_NAME(...))`: descending alignment, then name.
    ByAlignmentThenName,
    /// `REVERSE(...)`, alone or around `SORT_BY_NAME`: by name, descending.
    ByNameReverse,
    /// `SORT_BY_INIT_PRIORITY(REVERSE(...))`: highest priority number first.
    ByInitPriorityReverse,
    /// Frontend-specific composed sort; interpreted by bald-script-sort-policy.
    Composed(u8),
    ByNameReverseThenAlignment,
    ByAlignmentThenNameReverse,
    Lld {
        outer: SectionOrder,
        inner: Option<SectionOrder>,
    },
}
/// `SORT(*)(...)` and `REVERSE(*)(...)` order files before ordering their sections.
/// Without one, sections sort across every file at once.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum FileSort {
    #[default]
    None,
    /// By archive (or file) name, then by member name.
    ByName,
    ByNameReverse,
}
