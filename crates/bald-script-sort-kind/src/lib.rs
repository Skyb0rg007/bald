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

/// A sorting wrapper's keyword, as the script spells it.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SortWord {
    Sort,
    SortByName,
    SortByAlignment,
    SortByInitPriority,
    SortNone,
    Reverse,
}

impl SortWord {
    pub fn parse(word: impl AsRef<[u8]>) -> Option<Self> {
        Some(match word.as_ref() {
            b"SORT" => Self::Sort,
            b"SORT_BY_NAME" => Self::SortByName,
            b"SORT_BY_ALIGNMENT" => Self::SortByAlignment,
            b"SORT_BY_INIT_PRIORITY" => Self::SortByInitPriority,
            b"SORT_NONE" => Self::SortNone,
            b"REVERSE" => Self::Reverse,
            _ => return None,
        })
    }
    pub const fn keyword(self) -> &'static str {
        match self {
            Self::Sort => "SORT",
            Self::SortByName => "SORT_BY_NAME",
            Self::SortByAlignment => "SORT_BY_ALIGNMENT",
            Self::SortByInitPriority => "SORT_BY_INIT_PRIORITY",
            Self::SortNone => "SORT_NONE",
            Self::Reverse => "REVERSE",
        }
    }
}

impl std::fmt::Display for SortWord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.keyword())
    }
}
