//! Positional ELF undefined-reference options, before output defaults are applied.
use bald_args_elf::{UndefAction, Unresolved};

/// The most recent explicit choice between --warn- and --error-unresolved-symbols.
#[derive(Clone, Copy, Default, Eq, PartialEq)]
pub enum Severity {
    #[default]
    Error,
    Warning,
}

/// Diagnostic requests are independent until the driver resolves them.
#[derive(Clone, Copy, Default)]
pub struct DiagnosticPolicy {
    pub severity: Severity,
    keep_output: bool,
}

impl DiagnosticPolicy {
    pub fn retain_output(&mut self) {
        self.keep_output = true;
    }

    pub fn retains_output(self) -> bool {
        self.keep_output
    }

    pub fn action(self, lld: bool) -> UndefAction {
        match (self.severity, self.keep_output, lld) {
            (_, true, true) | (Severity::Error, true, false) => UndefAction::ReportOnly,
            (Severity::Warning, _, _) => UndefAction::Warn,
            (Severity::Error, false, _) => UndefAction::Fail,
        }
    }
}

#[derive(Clone, Copy, Default, Debug, Eq, PartialEq)]
pub enum Preference {
    #[default]
    Inherit,
    Report,
    Ignore,
}

// Resolution and binding also observe whether -z defs is active. A later
// reporting mode preserves it, while an ignoring mode clears it.
#[derive(Clone, Copy, Default)]
enum ObjectPolicy {
    #[default]
    Inherit,
    Defs,
    Report,
    ReportWithDefs,
    Ignore,
}

#[derive(Clone, Copy, Default)]
pub struct UnresolvedPolicy {
    objects: ObjectPolicy,
    libraries: Preference,
}

pub struct ResolvedPolicy(UnresolvedPolicy);

impl UnresolvedPolicy {
    pub fn objects(self) -> Preference {
        match self.objects {
            ObjectPolicy::Inherit => Preference::Inherit,
            ObjectPolicy::Ignore => Preference::Ignore,
            ObjectPolicy::Defs | ObjectPolicy::Report | ObjectPolicy::ReportWithDefs => Preference::Report,
        }
    }

    pub fn libraries(self) -> Preference {
        self.libraries
    }

    fn defs(self) -> bool {
        matches!(self.objects, ObjectPolicy::Defs | ObjectPolicy::ReportWithDefs)
    }

    /// --unresolved-symbols replaces both preferences.
    pub fn set_mode(&mut self, mode: Unresolved) {
        self.objects = match mode {
            Unresolved::IgnoreAll | Unresolved::IgnoreInObjectFiles => ObjectPolicy::Ignore,
            Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs if self.defs() => ObjectPolicy::ReportWithDefs,
            Unresolved::ReportAll | Unresolved::IgnoreInSharedLibs => ObjectPolicy::Report,
            Unresolved::Default if self.defs() => ObjectPolicy::Defs,
            Unresolved::Default => ObjectPolicy::Inherit,
        };
        self.set_allow_shlib_undefined(mode.ignores_shared_libs());
    }

    pub fn set_defs(&mut self) {
        self.objects = match self.objects {
            ObjectPolicy::Inherit | ObjectPolicy::Defs => ObjectPolicy::Defs,
            ObjectPolicy::Report | ObjectPolicy::Ignore | ObjectPolicy::ReportWithDefs => ObjectPolicy::ReportWithDefs,
        };
    }

    pub fn set_undefs(&mut self) {
        self.objects = ObjectPolicy::Ignore;
    }

    pub fn set_allow_shlib_undefined(&mut self, allow: bool) {
        self.libraries = if allow { Preference::Ignore } else { Preference::Report };
    }

    /// GNU retains the defaults from -shared after a later output-mode switch.
    /// Project the two preferences onto the existing linker arguments once.
    pub fn resolve(mut self, left_shared_mode: bool) -> ResolvedPolicy {
        if left_shared_mode {
            if self.libraries() == Preference::Inherit {
                self.libraries = Preference::Ignore;
            }
            if self.objects() == Preference::Inherit {
                self.objects = ObjectPolicy::Ignore;
            }
        }
        ResolvedPolicy(self)
    }
}

impl ResolvedPolicy {
    pub fn mode(&self) -> Unresolved {
        let mode = match self.0.objects {
            ObjectPolicy::Inherit | ObjectPolicy::Defs => Unresolved::Default,
            ObjectPolicy::Ignore => Unresolved::IgnoreInObjectFiles,
            ObjectPolicy::Report | ObjectPolicy::ReportWithDefs => Unresolved::ReportAll,
        };
        mode.with_shlib_undefined(self.libraries() == Preference::Ignore)
    }

    pub fn no_undefined(&self) -> bool {
        self.0.defs()
    }

    pub fn libraries(&self) -> Preference {
        self.0.libraries
    }
}
