//! Tokenized `.drectve` options with where each came from: the section that
//! held it, the bytes it started at, and whether it used GNU's spelling.
//! GNU ld's PE readers act only on some options, spelled their own way.
use bald_coff_directives::Directive;

/// A parsed option with its producer syntax retained for GNU compatibility.
#[derive(Clone, Debug)]
pub struct SourceDirective<'a> {
    directive: Directive<'a>,
    raw_tail: &'a [u8],
    source_section: u32,
    gnu_export: bool,
}

impl<'a> SourceDirective<'a> {
    #[inline]
    pub const fn directive(&self) -> &Directive<'a> {
        &self.directive
    }

    #[inline]
    pub fn name(&self) -> &[u8] {
        self.directive.name()
    }

    #[inline]
    pub fn value(&self) -> Option<&[u8]> {
        self.directive.value()
    }

    /// Whether the export uses GNU's exact lowercase dash spelling.
    #[inline]
    pub const fn gnu_export(&self) -> bool {
        self.gnu_export
    }

    /// The source section identifier supplied to `append_section`.
    #[inline]
    pub const fn source_section(&self) -> u32 {
        self.source_section
    }

    /// The original section bytes from this option's start to the section's end.
    #[inline]
    pub const fn raw_tail(&self) -> &'a [u8] {
        self.raw_tail
    }

    /// Whether GNU ld's PE DEF and common-alignment readers understand this
    /// dash directive.
    pub fn gnu_supported(&self) -> bool {
        self.raw_tail.first() == Some(&b'-')
            && matches!(self.name(), b"export" | b"aligncomm" | b"exclude-symbols" | b"heap" | b"stack" | b"attr")
    }
}

/// Append the options of `data`, the `.drectve` section `source_section`.
pub fn append_section<'a>(data: &'a [u8], source_section: u32, directives: &mut Vec<SourceDirective<'a>>) {
    directives.extend(bald_coff_directives::directives(data).map(|directive| {
        let span = directive.span();
        let raw = &data[span.clone()];
        let gnu_export = raw.starts_with(b"-export:") || raw == b"-export";
        SourceDirective { directive, raw_tail: &data[span.start..], source_section, gnu_export }
    }));
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sources(data: &[u8]) -> Vec<SourceDirective<'_>> {
        let mut sources = Vec::new();
        append_section(data, 0, &mut sources);
        sources
    }

    #[test]
    fn export_producer_syntax_is_retained_without_changing_tokens() {
        let parsed = sources(b"-export:a,@3 /EXPORT:b,@4 /export:c -EXPORT:d");
        assert_eq!(parsed.iter().map(SourceDirective::gnu_export).collect::<Vec<_>>(), [true, false, false, false]);
        assert_eq!(
            parsed.iter().map(SourceDirective::name).collect::<Vec<_>>(),
            [b"export".as_slice(), b"EXPORT", b"export", b"EXPORT"]
        );
    }

    #[test]
    fn raw_provenance_respects_quoted_spelling_and_corrupt_fragments() {
        for data in [
            b"\"-export:a,@3\" -ex\"port\":b /EXPORT:c".as_slice(),
            b" -export:\"unterminated",
            b"\0\0",
            b"/export:\"a\\\"b\" -x:",
        ] {
            let plain: Vec<_> = bald_coff_directives::directives(data).collect();
            let sources = sources(data);
            assert_eq!(plain.len(), sources.len());
            for (plain, source) in plain.iter().zip(&sources) {
                assert_eq!(plain, source.directive());
                assert_eq!(source.raw_tail(), &data[plain.span().start..]);
            }
        }
        assert!(sources(b"\"-export:a,@3\" -ex\"port\":b /EXPORT:c").iter().all(|s| !s.gnu_export()));
        assert!(sources(b"-export -export\"\":a").iter().map(SourceDirective::gnu_export).eq([true, false]));
    }

    #[test]
    fn only_gnu_dash_directives_are_gnu_supported() {
        let parsed = sources(b"-export:a /export:b -aligncomm:c,4 -heap:1 -include:d bare");
        assert_eq!(
            parsed.iter().map(SourceDirective::gnu_supported).collect::<Vec<_>>(),
            [true, false, true, true, false, false]
        );
    }
}
