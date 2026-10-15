//! lld-link options that exist only for link.exe compatibility, which
//! lld-link 23 takes and does nothing with, and the lld-link options Bald
//! recognises but refuses by name.

/// Whether lld-link 23 takes `/name` (`value` `None`) or `/name:value`, with
/// `name` in lower case, as a link.exe option it ignores. MSBuild passes
/// several of these on every link (`/ERRORREPORT:PROMPT`, `/TLBID:1`).
pub fn ignored(name: &str, value: Option<&str>) -> bool {
    match value {
        None => IGNORED_FLAGS.contains(&name),
        Some(_) => IGNORED_WITH_VALUE.contains(&name),
    }
}

/// lld-link's ignored flags, which take no value (`/LTCG:x` is the other
/// list's).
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

/// lld-link's ignored options with a `:value`, which may be empty.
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

/// lld-link options Bald recognises but cannot honour.
pub const UNSUPPORTED: &[&str] = &[
    "lldltocachepolicy",
    "lldsavetemps",
    "lldemit",
    "lto-cs-profile-file",
    "lto-cs-profile-generate",
    "lto-obj-path",
    "lto-sample-profile",
    "fat-lto-objects",
    "dwodir",
    "thinlto-distributor",
    "thinlto-distributor-arg",
    "thinlto-emit-imports-files",
    "thinlto-index-only",
    "thinlto-object-suffix-replace",
    "thinlto-prefix-replace",
    "thinlto-remote-compiler",
    "thinlto-remote-compiler-arg",
    "thinlto-remote-compiler-prepend-arg",
    "vfsoverlay",
    "print-symbol-order",
    "sectionlayout",
    "stub",
    "pdbstream",
];

#[cfg(test)]
mod tests {
    use super::ignored;

    #[test]
    fn link_exe_options_are_ignored_in_lld_link_forms_only() {
        assert!(ignored("errorreport", Some("prompt")));
        assert!(ignored("errorreport", Some("")));
        assert!(!ignored("errorreport", None));
        assert!(ignored("ltcg", None) && ignored("ltcg", Some("incremental")));
        assert!(ignored("noexp", None));
        assert!(!ignored("noexp", Some("x")));
        assert!(!ignored("nologo", None), "taken by the core options");
    }
}
