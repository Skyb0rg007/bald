//! Roots needed by native COFF objects and PE output policy.
use super::{ParsedCoff, Result};
use bald_pe_export_request::parse_export;
use bald_pe_write_plan::export_filter::AutoExportFilter;
use std::collections::BTreeSet;

pub struct Roots<'a> {
    pub entry: &'a str,
    pub exports: &'a [String],
    pub export_all: bool,
    /// An i386 link, whose export names are C names: the symbol has `_`.
    pub i386: bool,
    pub filter: AutoExportFilter<'a>,
}
impl Roots<'_> {
    pub(crate) fn collect(&self, objects: &[ParsedCoff<'_>]) -> Result<BTreeSet<String>> {
        let mut roots = BTreeSet::from([
            self.entry.to_owned(),
            "_tls_used".into(),
            "_load_config_used".into(),
            "__tls_used".into(),
            "__load_config_used".into(),
        ]);
        // On i386 an export of a C name `x` binds the symbol `_x`, as
        // lld-link and GNU ld decorate it; keeping both spellings visible
        // is harmless where the name was decorated already.
        let mut export = |export: bald_pe_export_request::ExportRequest| {
            if export.forwarder {
                return;
            }
            if self.i386 && !export.target.starts_with(['?', '@']) {
                roots.insert(format!("_{}", export.target));
            }
            roots.insert(export.target);
        };
        for value in self.exports {
            export(parse_export(value.as_bytes(), "command line")?);
        }
        for object in objects {
            for value in object.directive_values(b"export") {
                export(parse_export(value, &object.name)?);
            }
        }
        for object in objects {
            for value in object.directive_values(b"include") {
                roots.insert(std::str::from_utf8(value)?.to_owned());
            }
            for value in object.directive_values(b"alternatename") {
                if let Some((_, target)) = std::str::from_utf8(value)?.split_once('=') {
                    roots.insert(target.to_owned());
                }
            }
        }
        Ok(roots)
    }
}
