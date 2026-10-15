//! Roots needed by native COFF objects and PE output policy.
use super::{ParsedCoff, Result};
use bald_pe_export_request::parse_export;
use bald_pe_write_plan::export_filter::AutoExportFilter;
use std::collections::BTreeSet;

pub struct Roots<'a> {
    pub entry: &'a str,
    pub exports: &'a [String],
    pub export_all: bool,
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
        for value in self.exports {
            let export = parse_export(value.as_bytes(), "command line")?;
            if !export.forwarder {
                roots.insert(export.target);
            }
        }
        for object in objects {
            for value in object.directive_values(b"export") {
                let export = parse_export(value, &object.name)?;
                if !export.forwarder {
                    roots.insert(export.target);
                }
            }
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
