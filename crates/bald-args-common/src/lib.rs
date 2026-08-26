/// A positional input: an object/archive path, or a library reference.
/// Order is preserved because it determines symbol-resolution precedence.
pub enum InputKind {
    /// A directly named input file, borrowed from the leaked command line.
    File(&'static str),
    Lib(String),
    /// `-framework Foo`, resolved under the framework search paths.
    Framework(String),
}

/// Per-input switches captured at the position where an input appeared.
pub struct Input {
    pub kind: InputKind,
    /// True only for a plain positional file token from the command line.
    pub direct: bool,
    pub as_needed: bool,
    pub whole_archive: bool,
    pub weak: bool,
    pub lazy: bool,
    pub binary: bool,
    pub link_static: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum IcfArg {
    #[default]
    None,
    Safe,
    All,
}
