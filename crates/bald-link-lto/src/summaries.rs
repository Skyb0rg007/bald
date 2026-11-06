//! Reconstruct opaque LLVM summaries before deciding which lazy IR to compile.
use anyhow::{Result, ensure};
use bald_input_scan::{is_bitcode, retain_plugin_summary};
use bald_input_storage::LinkStorage;
use bald_input_types::{LazySym, LtoUnit, RawInput};
use bald_link_lto_plugin::PluginSetup;
use bald_lto_abi::{LDPK_COMMON, LDPK_DEF, LDPK_UNDEF, LDPK_WEAKDEF, LDPK_WEAKUNDEF, PluginSym};
use rustc_hash::FxHashMap;

type Claim = (usize, usize, Vec<PluginSym>, String);
#[derive(Default)]
pub(super) struct Claims(FxHashMap<usize, Claim>);
impl Claims {
    pub(super) fn take<'link>(
        &mut self,
        unit: &LtoUnit<'link>,
        plugins: &mut [PluginSetup<'link>],
    ) -> Option<(usize, usize, Vec<PluginSym>)> {
        let (owner, handle, symbols, name) = self.0.remove(&(std::ptr::from_ref(unit) as usize))?;
        if let Some(index) = &mut plugins[owner].index {
            index.inputs.push((handle, name, unit.data));
        }
        Some((owner, handle, symbols))
    }
}
pub fn needed(raw: &[RawInput<'_>]) -> bool {
    facts(raw).0
}

pub(super) fn facts(raw: &[RawInput<'_>]) -> (bool, bool) {
    let mut mixed = false;
    let opaque = raw.iter().any(|unit| match unit {
        RawInput::Lto(unit) => {
            mixed |= unit.has_object_only;
            unit.syms.is_none() && is_bitcode(unit.data)
        }
        RawInput::Object(_) | RawInput::Member(_) | RawInput::Dso(_) => false,
    });
    (opaque, mixed)
}

#[cold]
#[inline(never)]
pub(super) fn claim<'link>(
    storage: &'link LinkStorage,
    raw: &mut [RawInput<'link>],
    plugins: &mut [PluginSetup<'link>],
    verbose: bool,
    lld: bool,
    index_options: &[String],
) -> Result<Box<Claims>> {
    let mut claims = Box::<Claims>::default();
    let mut names: FxHashMap<std::borrow::Cow<'_, str>, usize> = FxHashMap::default();
    let index_options = (lld && bald_lto_index::skipped::enabled(index_options))
        .then(|| (index_options, bald_lto_index::skipped::empty_object_suffix(index_options)));
    for input in raw {
        let RawInput::Lto(unit) = input else { continue };
        let name = bald_link_lto_generated::index_order::next_claim_name(unit, &mut names, lld, index_options);
        if !is_bitcode(unit.data) {
            continue;
        }
        let data = if unit.syms.is_none() {
            if verbose {
                eprintln!("bald: reconstructing LLVM symbol summary for {}", unit.name);
            }
            bald_llvm_irsymtab::bitstream::without_symbol_tables(unit.data)?
                .map(|bytes| storage.retain(bytes).as_slice())
                .unwrap_or(unit.data)
        } else {
            unit.data
        };
        for (owner, setup) in plugins.iter_mut().enumerate() {
            let Some(handle) = setup.plugin.claim(&name, data)? else {
                continue;
            };
            let symbols = setup.plugin.take_symbols(handle);
            ensure!(
                symbols.iter().all(|symbol| matches!(
                    symbol.kind,
                    LDPK_DEF | LDPK_WEAKDEF | LDPK_COMMON | LDPK_UNDEF | LDPK_WEAKUNDEF
                )),
                "LLVM plugin returned an unsupported symbol kind"
            );
            let (syms, meta) = if unit.syms.is_none() {
                let rows = symbols.iter().map(|symbol| {
                    let name = storage.retain(symbol.name.clone()).as_slice();
                    match symbol.kind {
                        LDPK_DEF => LazySym::StrongDef(name),
                        LDPK_WEAKDEF => LazySym::Def(name),
                        LDPK_COMMON => LazySym::Common(name),
                        LDPK_UNDEF => LazySym::StrongUndef(name),
                        _ => LazySym::WeakUndef(name),
                    }
                });
                let (syms, meta) = retain_plugin_summary(storage, storage.name_hash().keys(), symbols.len(), rows);
                (Some(syms), meta)
            } else {
                (unit.syms, unit.meta)
            };
            // Every occurrence needs its own cache identity, including repeated
            // paths. Borrowed rows belong to storage; teardown only drops metadata.
            let replacement = storage.with_arena(|arena| unsafe {
                arena.boxed_borrowed(LtoUnit {
                    grouped: unit.grouped.load(std::sync::atomic::Ordering::Relaxed).into(),
                    archive_offset: unit.archive_offset,
                    syms,
                    meta,
                    data,
                    ..**unit
                })
            });
            claims.0.insert(std::ptr::from_ref(replacement) as usize, (owner, handle, symbols, name));
            *unit = replacement;
            break;
        }
    }
    Ok(claims)
}
