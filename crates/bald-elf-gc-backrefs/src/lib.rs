//! A conservative GC proof for GNU's otherwise-undefined backward fallback.
//!
//! Ordinary forward extraction never enters this module. After a backward
//! load, a private function section with no possible outside reference may
//! prove its references dead. Only temporary extraction views omit them;
//! materialization and final resolution still see the original ELF symbols.
mod proof;
use anyhow::Result;
use bald_input_cache_state::CacheRecorder;
use bald_input_materialize::PreParsed;
use bald_input_storage::LinkStorage;
use bald_input_types::{GsymMeta, LazySym, ObjectFile};
use bald_resolve_extract_types::{ExtractionInput, ExtractionView, Roots, Selection, WhyExtract};
use bald_resolve_scan_order::ScanOrder;
use rustc_hash::FxHashMap;

/// Options whose native GC roots admit the conservative local proof.
/// Scripts, exports, aliases and custom init/fini roots keep full extraction.
pub fn permitted(args: &bald_args_elf::LinkArgs<'_, '_>) -> bool {
    args.elf.layout.gc_sections
        && !args.elf.linking.ld_lld
        && !args.elf.output_kind.is_shared()
        && !args.elf.output_kind.is_relocatable()
        && !args.elf.linking.export_dynamic
        && !args.elf.linking.gc_keep_exported
        && args.elf.dynamic.dynamic_list.is_none()
        && args.elf.script.script_sections.is_none()
        && args.elf.dynamic.version_script.is_none()
        && args.elf.dynamic.defsyms.is_empty()
        && args.elf.dynamic.defsym_aliases.is_empty()
        && args.common.init.as_deref().is_none_or(|name| name == "_init")
        && args.elf.linking.fini.as_deref().is_none_or(|name| name == "_fini")
}

/// The cheap sorted-order check leaves ordinary GC archive links untouched.
pub fn needed<'link, T: ExtractionInput<'link>>(files: &[T], selection: &Selection) -> bool {
    if selection.order.is_sorted() {
        return false;
    }
    let order = ScanOrder::new(files);
    let mut previous = None;
    for &member in &selection.order {
        if previous.is_some_and(|before| order.common_backward(member, before)) {
            return true;
        }
        previous = Some(member);
    }
    false
}

fn plain(name: &[u8]) -> &[u8] {
    name.split(|&byte| byte == b'@').next().unwrap_or(name)
}

#[derive(Default)]
struct ProviderHorizon {
    rank: u32,
    until: u32,
    regular: bool,
}
impl ProviderHorizon {
    fn add(&mut self, lazy: bool, rank: u32, until: u32) {
        self.regular |= !lazy || rank == 0 || until == 0;
        self.rank = self.rank.max(rank);
        self.until = self.until.max(until);
    }
    fn passed(&self, referrer: u32) -> bool {
        !self.regular && referrer != 0 && self.rank < referrer && self.until <= referrer
    }
}
struct Facts<'link> {
    external: FxHashMap<&'link [u8], usize>,
    providers: FxHashMap<&'link [u8], ProviderHorizon>,
}

/// Include every potential input, even unselected members. Removing a dead
/// backwards demand must not remove ordinary forward extraction or retention
/// of a DSO that also supplies that name, both of which precede final GC.
fn references<'link, T: ExtractionInput<'link>>(files: &[T]) -> Facts<'link> {
    let mut names = FxHashMap::default();
    let mut providers: FxHashMap<&[u8], ProviderHorizon> = FxHashMap::default();
    let mut note = |name: &'link [u8], source: usize| {
        names
            .entry(plain(name))
            .and_modify(|old| {
                if *old != source {
                    *old = usize::MAX;
                }
            })
            .or_insert(source);
    };
    let mut define = |name: &'link [u8], lazy, rank, until| {
        // A non-default version does not supply the plain spelling.
        let name = match name.iter().position(|&byte| byte == b'@') {
            Some(at) if name.get(at + 1) == Some(&b'@') => &name[..at],
            Some(_) => return,
            None => name,
        };
        providers.entry(name).or_default().add(lazy, rank, until);
    };
    for (index, file) in files.iter().enumerate() {
        match file.extraction_view() {
            ExtractionView::Object(object) => {
                for symbol in &object.symbols[object.first_global..] {
                    if symbol.is_undef() {
                        note(object.sym_name(symbol), index);
                    } else {
                        define(object.sym_name(symbol), false, 0, 0);
                    }
                }
            }
            ExtractionView::Summary { syms, lazy, .. } => {
                for symbol in syms {
                    match *symbol {
                        LazySym::StrongUndef(name) | LazySym::WeakUndef(name) => note(name, index),
                        LazySym::Def(name) | LazySym::StrongDef(name) | LazySym::Common(name) => {
                            define(name, lazy, file.rank(), file.read_until());
                        }
                    }
                }
            }
            ExtractionView::Dso(dso) => {
                for reference in &dso.refs {
                    note(reference.name, index);
                }
                // Preemption can export the program's definition even when
                // the library's own spelling is defined rather than undefined.
                for &name in dso.defs.keys() {
                    note(name, index);
                    define(name, false, 0, 0);
                }
            }
        }
    }
    Facts { external: names, providers }
}

struct Summary<'link> {
    name: &'link str,
    data: &'link [u8],
    syms: &'link [LazySym<'link>],
    meta: &'link [GsymMeta],
    lazy: bool,
}
struct View<'a, 'link, T> {
    original: &'a T,
    summary: Option<Summary<'link>>,
}
impl<'link, T: ExtractionInput<'link>> ExtractionInput<'link> for View<'_, 'link, T> {
    fn group_input_kept(&self) -> bool {
        self.original.group_input_kept()
    }
    fn group_event_pass(&self) -> u32 {
        self.original.group_event_pass()
    }
    fn is_plugin_input(&self) -> bool {
        self.original.is_plugin_input()
    }
    fn grouped(&self) -> bool {
        self.original.grouped()
    }
    fn extraction_queries_complete(&self) -> bool {
        self.original.extraction_queries_complete()
    }
    fn archive_name_len(&self) -> u32 {
        self.original.archive_name_len()
    }
    fn rank(&self) -> u32 {
        self.original.rank()
    }
    fn read_until(&self) -> u32 {
        self.original.read_until()
    }
    fn extraction_view(&self) -> ExtractionView<'_, 'link> {
        match &self.summary {
            Some(summary) => ExtractionView::Summary {
                name: summary.name,
                data: summary.data,
                syms: summary.syms,
                meta: summary.meta,
                lazy: summary.lazy,
            },
            None => self.original.extraction_view(),
        }
    }
}

fn object<'link, T: ExtractionInput<'link>>(
    storage: &'link LinkStorage,
    pre: &PreParsed<'link>,
    index: usize,
    file: &T,
) -> Option<&'link ObjectFile<'link>> {
    match file.extraction_view() {
        ExtractionView::Object(object) => {
            // SAFETY: the generic view borrows its record; its fields still
            // borrow link-owned data. Teardown drops owned containers only.
            Some(unsafe { storage.retain_borrowed((*object).clone()) })
        }
        ExtractionView::Summary { name, data, meta, lazy: true, .. }
            if data.starts_with(b"\x7fELF") && !file.is_plugin_input() =>
        {
            pre.remember_globals(index, meta);
            pre.fill(storage, index, name, data, (file.archive_name_len(), file.rank()))
        }
        ExtractionView::Summary { .. } | ExtractionView::Dso(_) => None,
    }
}

fn filtered<'link, T: ExtractionInput<'link>>(
    storage: &'link LinkStorage,
    original: &T,
    object: &ObjectFile<'link>,
    dead: &[bool],
) -> Option<Summary<'link>> {
    let (mut syms, mut meta) = (Vec::new(), Vec::new());
    let (name, data, lazy) = match original.extraction_view() {
        ExtractionView::Summary { name, data, syms: old, meta: rows, lazy } => {
            if old.len() != dead.len() || rows.len() != dead.len() {
                return None;
            }
            for ((&symbol, &row), &omit) in old.iter().zip(rows).zip(dead) {
                if !omit {
                    syms.push(symbol);
                    meta.push(row);
                }
            }
            (name, data, lazy)
        }
        ExtractionView::Object(_) => {
            let globals = &object.symbols[object.first_global..];
            if globals.len() != dead.len() || object.gsym_meta.len() != dead.len() {
                return None;
            }
            for ((symbol, &row), &omit) in globals.iter().zip(object.gsym_meta).zip(dead) {
                if omit {
                    continue;
                }
                let name = object.sym_name(symbol);
                syms.push(if symbol.is_undef() {
                    if symbol.binding() == bald_elf_types::STB_WEAK {
                        LazySym::WeakUndef(name)
                    } else {
                        LazySym::StrongUndef(name)
                    }
                } else if symbol.is_common() {
                    LazySym::Common(name)
                } else if symbol.binding() == bald_elf_types::STB_WEAK {
                    LazySym::Def(name)
                } else {
                    LazySym::StrongDef(name)
                });
                meta.push(row);
            }
            (object.name, object.data, false)
        }
        ExtractionView::Dso(_) => return None,
    };
    Some(Summary {
        name,
        data,
        lazy,
        // SAFETY: every symbol name borrows the link's retained input data.
        syms: unsafe { storage.retain_borrowed(syms) }.as_slice(),
        meta: storage.retain(meta).as_slice(),
    })
}

#[expect(clippy::too_many_arguments, reason = "rare replay preserves the selector's existing phase inputs")]
pub fn replay<'link, T: ExtractionInput<'link>>(
    storage: &'link LinkStorage,
    cache: CacheRecorder<'link>,
    files: &[T],
    roots: Roots<'_>,
    selected: &Selection,
    pre: &PreParsed<'link>,
    mut why: Option<&mut Vec<WhyExtract<'link>>>,
    globs: Option<(&[String], usize)>,
) -> Result<Option<Selection>> {
    // A custom definition or plugin may introduce roots not in native ELF.
    if roots.ld_lld
        || roots.lto.count != 0
        || !roots.definitions.is_empty()
        || !roots.wrap.is_empty()
        || roots
            .expressions
            .is_some_and(|plan| !plan.reads.is_empty() || !plan.externs.is_empty() || !plan.provides.is_empty())
        || files.iter().any(|file| file.is_plugin_input() || !file.extraction_queries_complete())
    {
        return Ok(None);
    }
    let facts = references(files);
    let order = ScanOrder::new(files);
    let earliest = selected
        .order
        .iter()
        .copied()
        .filter(|&index| files[index].rank() != 0)
        .min_by_key(|&index| (files[index].read_until(), files[index].rank()));
    let Some(earliest) = earliest else {
        return Ok(None);
    };
    let mut views = Vec::with_capacity(files.len());
    let mut changed = false;
    for (index, file) in files.iter().enumerate() {
        let summary = if selected.live[index] && order.common_backward(earliest, index) {
            object(storage, pre, index, file)
                .and_then(|object| proof::dead_references(storage, cache, object, index, &facts.external, &roots))
                .and_then(|(object, mut dead)| {
                    for (symbol, omit) in object.symbols[object.first_global..].iter().zip(&mut dead) {
                        *omit &= facts
                            .providers
                            .get(object.sym_name(symbol))
                            .is_some_and(|provider| provider.passed(file.rank()));
                    }
                    dead.iter().any(|&omit| omit).then(|| filtered(storage, file, object, &dead)).flatten()
                })
        } else {
            None
        };
        changed |= summary.is_some();
        views.push(View { original: file, summary });
    }
    if !changed {
        return Ok(None);
    }
    if let Some(records) = why.as_deref_mut() {
        records.clear();
    }
    // The final materializer still owns `files`, not these temporary views.
    bald_resolve_extract::select_live_pipelined_globs(storage, &views, roots, None, None, why, globs).map(Some)
}

#[cfg(test)]
mod tests {
    use super::ProviderHorizon;

    #[test]
    fn only_providers_in_archives_passed_for_good_allow_the_proof() {
        let mut providers = ProviderHorizon::default();
        providers.add(true, 4, 4);
        assert!(providers.passed(8));
        assert!(!providers.passed(4), "the archive's own group is still scanned");
        providers.add(true, 6, 10);
        assert!(!providers.passed(8), "a repeated archive remains available");
        assert!(providers.passed(12));
        providers.add(true, 16, 16);
        assert!(!providers.passed(12), "a later archive still extracts for a dead reference");
    }

    #[test]
    fn a_shared_or_regular_definition_keeps_original_demand() {
        let mut providers = ProviderHorizon::default();
        providers.add(true, 4, 4);
        providers.add(false, 6, 6);
        assert!(!providers.passed(8), "DSO retention is decided before GC");
        let mut unknown = ProviderHorizon::default();
        unknown.add(true, 0, 0);
        assert!(!unknown.passed(8), "unknown command positions stay conservative");
    }
}
