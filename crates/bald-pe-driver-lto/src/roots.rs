//! Roots needed by native COFF objects and PE output policy.
use super::{ParsedCoff, Result};
use anyhow::Context as _;
use bald_pe_auto_export::filter::AutoExportFilter;
use bald_pe_export_request::parse_export;
use bald_pe_write_types::{StdcallExports, find_mangle, lld_decorated};
use bstr::ByteSlice;
use rustc_hash::FxHashSet;
use std::cell::OnceCell;
use std::collections::BTreeSet;

pub struct Roots<'a> {
    pub entry: &'a str,
    pub exports: &'a [bald_pe_export_request::ExportRequest],
    pub export_all: bool,
    /// An i386 link, whose export names are C names: the symbol has `_`.
    pub i386: bool,
    pub stdcall: StdcallExports,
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
        // Preserve definition order for findMangle's first match. Only
        // links with exports that need decoration build this symbol view.
        let definitions = OnceCell::new();
        let defined = || {
            objects.iter().flat_map(|object| {
                object
                    .symbols
                    .iter()
                    .filter(|symbol| {
                        symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_WEAK_EXTERNAL
                            || symbol.storage_class == bald_coff_types::IMAGE_SYM_CLASS_EXTERNAL
                                && (symbol.section_number != 0 || symbol.value != 0)
                    })
                    .map(|symbol| object.symbol_name(symbol))
            })
        };
        let mut export =
            |export: bald_pe_export_request::ExportRequest, directive: bool| -> Result<()> {
                if export.forwarder {
                    return Ok(());
                }
                let target = std::str::from_utf8(&export.target)
                    .context("non-UTF-8 LTO export target is unsupported")?;
                // MSVC directives already name their COFF symbols. The writer
                // decorates command-line/.def names and MinGW i386 directives.
                if directive && self.stdcall.msvc && (!self.i386 || !self.stdcall.mingw) {
                    roots.insert(target.to_owned());
                    return Ok(());
                }
                let as_written = !self.i386
                    || if self.stdcall.msvc {
                        lld_decorated(export.target.as_bytes(), self.stdcall.mingw)
                    } else {
                        export.target.starts_with(b"@")
                    };
                let symbol = if as_written {
                    target.to_owned()
                } else {
                    format!("_{target}")
                };
                roots.insert(symbol.clone());
                if (self.i386 && self.stdcall.msvc && as_written)
                    || !(self.stdcall.msvc || self.stdcall.fixup)
                {
                    return Ok(());
                }
                let exact: &FxHashSet<&[u8]> = definitions.get_or_init(|| defined().collect());
                if !exact.contains(symbol.as_bytes())
                    && let Some(mangled) =
                        find_mangle(&symbol, self.i386, !self.stdcall.msvc, defined())
                {
                    roots.insert(String::from_utf8_lossy(mangled).into_owned());
                }
                Ok(())
            };
        for value in self.exports {
            export(value.clone(), false)?;
        }
        for object in objects {
            if self.filter.lld {
                for value in object.directive_values(b"export") {
                    export(parse_export(value, &object.name)?, true)?;
                }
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
