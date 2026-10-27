//! Frozen source7d82 lld-link ignored-option grammar.
const IGNORED_FLAGS: &[&str] = &[
    "ignoreidl",
    "ltcg",
    "assemblydebug",
    "throwingnew",
    "editandcontinue",
    "fastfail",
    "kernel",
    "pdbcompress",
    "emitpogophaseinfo",
    "nocoffgrpinfo",
    "noexp",
    "novcfeature",
];
const IGNORED_WITH_VALUE: &[&str] = &[
    "errorreport",
    "idlout",
    "ilk",
    "ltcg",
    "assemblydebug",
    "ltcgout",
    "maxilksize",
    "tlbid",
    "tlbout",
    "guardsym",
];
pub fn ignored(name: &str, value: Option<&str>) -> bool {
    match value {
        None => IGNORED_FLAGS.contains(&name),
        Some(_) => IGNORED_WITH_VALUE.contains(&name),
    }
}
