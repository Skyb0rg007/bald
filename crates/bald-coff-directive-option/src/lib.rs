//! The MSVC linker options a `.drectve` section may give.

/// A `.drectve` option, which its section spells in any case.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum DirectiveOption {
    Include,
    Export,
    AlternateName,
    DefaultLib,
    NoDefaultLib,
    FailIfMismatch,
    ManifestDependency,
    Section,
    Merge,
    DisallowLib,
    Entry,
    Subsystem,
    Stack,
    Release,
    ExcludeSymbols,
    AlignComm,
    EditAndContinue,
    GuardSym,
    ThrowingNew,
    InferAsanLibs,
    Heap,
    Attr,
}

impl DirectiveOption {
    const ALL: [Self; 22] = [
        Self::Include,
        Self::Export,
        Self::AlternateName,
        Self::DefaultLib,
        Self::NoDefaultLib,
        Self::FailIfMismatch,
        Self::ManifestDependency,
        Self::Section,
        Self::Merge,
        Self::DisallowLib,
        Self::Entry,
        Self::Subsystem,
        Self::Stack,
        Self::Release,
        Self::ExcludeSymbols,
        Self::AlignComm,
        Self::EditAndContinue,
        Self::GuardSym,
        Self::ThrowingNew,
        Self::InferAsanLibs,
        Self::Heap,
        Self::Attr,
    ];

    /// The option's name, lowercase.
    pub const fn name(self) -> &'static [u8] {
        match self {
            Self::Include => b"include",
            Self::Export => b"export",
            Self::AlternateName => b"alternatename",
            Self::DefaultLib => b"defaultlib",
            Self::NoDefaultLib => b"nodefaultlib",
            Self::FailIfMismatch => b"failifmismatch",
            Self::ManifestDependency => b"manifestdependency",
            Self::Section => b"section",
            Self::Merge => b"merge",
            Self::DisallowLib => b"disallowlib",
            Self::Entry => b"entry",
            Self::Subsystem => b"subsystem",
            Self::Stack => b"stack",
            Self::Release => b"release",
            Self::ExcludeSymbols => b"exclude-symbols",
            Self::AlignComm => b"aligncomm",
            Self::EditAndContinue => b"editandcontinue",
            Self::GuardSym => b"guardsym",
            Self::ThrowingNew => b"throwingnew",
            Self::InferAsanLibs => b"inferasanlibs",
            Self::Heap => b"heap",
            Self::Attr => b"attr",
        }
    }

    /// Whether a directive's `name` spells this option.
    #[inline]
    pub fn is(self, name: &[u8]) -> bool {
        name.eq_ignore_ascii_case(self.name())
    }

    /// The directive `/OPTION:value`, as the linker writes the ones it makes.
    pub fn spell(self, value: impl AsRef<[u8]>) -> Vec<u8> {
        [b"/", self.name(), b":", value.as_ref()].concat()
    }

    /// [`DirectiveOption::spell`] for a value that is text.
    pub fn spell_str(self, value: &str) -> String {
        // The names are ASCII, so the bytes stay UTF-8.
        String::from_utf8(self.spell(value)).expect("an ASCII option name")
    }

    /// The option a directive's `name` spells, if it is one of these.
    pub fn of(name: &[u8]) -> Option<Self> {
        Self::ALL.into_iter().find(|option| option.is(name))
    }
}
