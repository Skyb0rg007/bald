impl super::CoffObject<'_> {
    pub fn has_non_gnu_directives(&self) -> bool {
        self.directives
            .iter()
            .any(|source| !bald_coff_directives::gnu_supported(source))
    }
    /// Retain only directives with GNU PE semantics. Raw bytes remain available
    /// to the DEF parser and diagnostics; synthetic command-line objects bypass
    /// this input-only policy in the driver.
    pub fn retain_gnu_directives(&mut self) {
        if matches!(
            self.name.as_str(),
            "<command line>" | "<stdcall-fixup>" | "<auto-import>"
        ) {
            return;
        }
        self.directives.retain(bald_coff_directives::gnu_supported);
    }
}
